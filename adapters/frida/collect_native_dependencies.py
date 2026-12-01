#!/usr/bin/env python3
"""Bounded native ARM64 register/memory trace for one explicitly authorized target.

The target is not sandboxed. This worker only reports a concrete straight-line trace;
unsupported control flow, registers, memory regions, incomplete execution, and overflow fail closed.
"""
import json
import os
import signal
import sys
import threading

from frida_cache_scope import prepare_frida_cache

prepare_frida_cache()
import frida

MAX_ARGUMENTS = 32
MAX_ARGUMENT_BYTES = 4096
MAX_FUNCTION_BYTES = 4096
MAX_INSTRUCTIONS = 256
MAX_EVENTS = 512
MAX_REGISTERS = 16
MAX_MEMORY_OPERANDS = 2
MAX_MEMORY_RADIUS = 1024 * 1024

AGENT_TEMPLATE = r'''
const cfg = %s;
const image = Process.mainModule;
if (Process.arch !== 'arm64') throw new Error('ARM64 target required');
const target = image.base.add(ptr(cfg.functionOffset));
const functionLimit = Number(cfg.functionBytes);
if (functionLimit < 4 || functionLimit > 4096 || (functionLimit & 3) !== 0)
  throw new Error('invalid function byte limit');

// Preflight a complete, linear function body. Branches and calls would require
// explicit control-dependence modeling, so they are rejected in this first native slice.
const decoded = [];
let cursor = target;
let sawReturn = false;
for (let i = 0; i < 256 && cursor.sub(target).toInt32() < functionLimit; i++) {
  const instruction = Instruction.parse(cursor);
  const mnemonic = instruction.mnemonic.toLowerCase();
  const branch = /^(b(?:\.|$)|bl|blr|br|cbz|cbnz|tbz|tbnz|blraa|blrab)/.test(mnemonic);
  if (branch) throw new Error('control flow is outside native slice v1: ' + instruction.toString());
  decoded.push({ offset: offset(cursor.sub(image.base)), text: instruction.toString(),
                 mnemonic: mnemonic, size: instruction.size });
  cursor = cursor.add(instruction.size);
  if (mnemonic === 'ret') { sawReturn = true; break; }
}
if (!sawReturn || decoded.length === 0 || decoded.length > 256)
  throw new Error('function did not decode to a bounded straight-line RET');
const end = cursor;

const MAX_META = 256, MAX_TRACE_EVENTS = 512;
const HEADER_WORDS = 9, META_WORDS = 85, EVENT_WORDS = 75;
const totalWords = HEADER_WORDS + MAX_META * META_WORDS + MAX_TRACE_EVENTS * EVENT_WORDS;
const state = Memory.alloc(totalWords * 8);
state.writeByteArray(new Uint8Array(totalWords * 8).fill(0));
state.writePointer(target);
state.add(8).writePointer(end);
state.add(16).writePointer(image.base);

const cm = new CModule(`
#include <gum/gumstalker.h>
#include <gum/gumdefs.h>
#include <gum/gummemory.h>
#include <capstone.h>
#include <stdint.h>

#define MAX_META 256
#define MAX_TRACE_EVENTS 512
#define HEADER_WORDS 9
#define META_WORDS 85
#define EVENT_WORDS 75
#define META_READS 9
#define META_READ_WIDTHS 25
#define META_WRITES 41
#define META_WRITE_WIDTHS 57
#define META_MEMORY 73
#define EVENT_REGS 3
#define EVENT_MEMORY_ADDRESS 36
#define EVENT_MEMORY_READ 38
#define EVENT_REGS_AFTER 40
#define EVENT_MEMORY_WRITE 73
#define FLAG_OVERFLOW 1
#define FLAG_UNSUPPORTED 2
#define FLAG_STARTED 4
#define FLAG_RETURNED 8
#define ACCESS_READ 1
#define ACCESS_WRITE 2

typedef struct {
  guint64 header[HEADER_WORDS];
  guint64 metadata[MAX_META][META_WORDS];
  guint64 events[MAX_TRACE_EVENTS][EVENT_WORDS];
} TraceState;

static guint reg_index(guint reg, guint *width) {
  if (reg >= ARM64_REG_X0 && reg <= ARM64_REG_X28) { *width = 64; return reg - ARM64_REG_X0; }
  if (reg >= ARM64_REG_W0 && reg <= ARM64_REG_W28) { *width = 32; return reg - ARM64_REG_W0; }
  if (reg == ARM64_REG_X29 || reg == ARM64_REG_FP) { *width = 64; return 29; }
  if (reg == ARM64_REG_W29) { *width = 32; return 29; }
  if (reg == ARM64_REG_X30 || reg == ARM64_REG_LR) { *width = 64; return 30; }
  if (reg == ARM64_REG_W30) { *width = 32; return 30; }
  if (reg == ARM64_REG_SP) { *width = 64; return 31; }
  if (reg == ARM64_REG_WSP) { *width = 32; return 31; }
  if (reg == ARM64_REG_XZR || reg == ARM64_REG_WZR) { *width = 64; return 32; }
  return 0xffffffffU;
}

static guint64 register_value(GumCpuContext *ctx, guint index) {
  if (index <= 28) return ctx->x[index];
  if (index == 29) return ctx->fp;
  if (index == 30) return ctx->lr;
  if (index == 31) return ctx->sp;
  return 0;
}

static guint64 *metadata_at(TraceState *state, guint index) {
  return state->metadata[index];
}

static guint64 *event_at(TraceState *state, guint index) {
  return state->events[index];
}

static gint find_metadata(TraceState *state, guint64 pc) {
  for (guint i = 0; i < (guint) state->header[6]; i++)
    if (metadata_at(state, i)[0] == pc) return (gint) i;
  return -1;
}

static gboolean add_register(guint64 *metadata, gboolean write, guint raw_reg) {
  guint width = 0;
  guint index = reg_index(raw_reg, &width);
  if (index == 0xffffffffU) return FALSE;
  guint count_word = write ? 4 : 3;
  guint ids_word = write ? META_WRITES : META_READS;
  guint widths_word = write ? META_WRITE_WIDTHS : META_READ_WIDTHS;
  guint count = (guint) metadata[count_word];
  for (guint i = 0; i < count; i++) {
    if (metadata[ids_word + i] == index) {
      if (metadata[widths_word + i] < width) metadata[widths_word + i] = width;
      return TRUE;
    }
  }
  if (count >= 16) return FALSE;
  metadata[ids_word + count] = index;
  metadata[widths_word + count] = width;
  metadata[count_word]++;
  return TRUE;
}

static guint memory_width(const cs_insn *instruction) {
  switch (instruction->id) {
    case ARM64_INS_LDRB: case ARM64_INS_LDRSB: case ARM64_INS_STRB: return 1;
    case ARM64_INS_LDRH: case ARM64_INS_LDRSH: case ARM64_INS_STRH: return 2;
    case ARM64_INS_LDRSW: return 4;
    case ARM64_INS_LDR: case ARM64_INS_STR:
      for (guint i = 0; i < instruction->detail->arm64.op_count; i++) {
        const cs_arm64_op *operand = &instruction->detail->arm64.operands[i];
        if (operand->type == ARM64_OP_REG) {
          guint width = 0;
          (void) reg_index(operand->reg, &width);
          if (width != 0) return width / 8;
        }
      }
      return 0;
    default: return 0;
  }
}

static gboolean build_metadata(TraceState *state, guint64 *metadata, guint index,
    const cs_insn *instruction, csh capstone) {
  cs_regs reads, writes;
  uint8_t read_count = 0, write_count = 0;
  metadata[0] = instruction->address;
  metadata[1] = instruction->id;
  metadata[2] = instruction->size;
  metadata[7] = (guint64) state;
  metadata[8] = index;

  if (instruction->id == ARM64_INS_RET) {
    // A plain RET is the only control-flow instruction modeled by this version.
  } else if (cs_insn_group(capstone, instruction, CS_GRP_CALL)
      || cs_insn_group(capstone, instruction, CS_GRP_JUMP)
      || cs_insn_group(capstone, instruction, CS_GRP_INT)) {
    state->header[8] |= FLAG_UNSUPPORTED;
    metadata[6] |= FLAG_UNSUPPORTED;
  }

  if (instruction->detail == NULL || instruction->detail->arm64.writeback
      || cs_regs_access(capstone, instruction, reads, &read_count, writes, &write_count) != CS_ERR_OK) {
    state->header[8] |= FLAG_UNSUPPORTED;
    metadata[6] |= FLAG_UNSUPPORTED;
    return FALSE;
  }
  for (guint i = 0; i < read_count; i++) {
    if (!add_register(metadata, FALSE, reads[i])) {
      state->header[8] |= FLAG_UNSUPPORTED; metadata[6] |= FLAG_UNSUPPORTED;
      return FALSE;
    }
  }
  for (guint i = 0; i < write_count; i++) {
    if (!add_register(metadata, TRUE, writes[i])) {
      state->header[8] |= FLAG_UNSUPPORTED; metadata[6] |= FLAG_UNSUPPORTED;
      return FALSE;
    }
  }

  const cs_arm64 *arm = &instruction->detail->arm64;
  for (guint i = 0; i < arm->op_count; i++) {
    const cs_arm64_op *operand = &arm->operands[i];
    if (operand->type != ARM64_OP_MEM) continue;
    guint memory_count = (guint) metadata[5];
    guint width = memory_width(instruction);
    if (memory_count >= 2 || width == 0 || width > 8
        || operand->mem.index != ARM64_REG_INVALID) {
      state->header[8] |= FLAG_UNSUPPORTED; metadata[6] |= FLAG_UNSUPPORTED;
      return FALSE;
    }
    guint base_width = 0;
    guint base_index = reg_index(operand->mem.base, &base_width);
    if (base_index == 0xffffffffU || !add_register(metadata, FALSE, operand->mem.base)) {
      state->header[8] |= FLAG_UNSUPPORTED; metadata[6] |= FLAG_UNSUPPORTED;
      return FALSE;
    }
    guint access = 0;
    switch (instruction->id) {
      case ARM64_INS_LDR: case ARM64_INS_LDRB: case ARM64_INS_LDRH:
      case ARM64_INS_LDRSB: case ARM64_INS_LDRSH: case ARM64_INS_LDRSW:
        access = ACCESS_READ; break;
      case ARM64_INS_STR: case ARM64_INS_STRB: case ARM64_INS_STRH:
        access = ACCESS_WRITE; break;
      default:
        if (operand->access & CS_AC_READ) access |= ACCESS_READ;
        if (operand->access & CS_AC_WRITE) access |= ACCESS_WRITE;
        break;
    }
    if (access == 0) {
      state->header[8] |= FLAG_UNSUPPORTED; metadata[6] |= FLAG_UNSUPPORTED;
      return FALSE;
    }
    guint64 *mem = &metadata[META_MEMORY + memory_count * 6];
    mem[0] = base_index;
    mem[1] = 0xffffffffffffffffULL;
    mem[2] = (guint64) operand->mem.disp;
    mem[3] = width;
    mem[4] = access;
    mem[5] = 0;
    metadata[5]++;
  }
  return (metadata[6] & FLAG_UNSUPPORTED) == 0;
}

static gboolean read_memory(guint64 address, guint size, guint64 *value) {
  gsize bytes_read = 0;
  guint8 *bytes = gum_memory_read((gconstpointer) (guintptr) address, size, &bytes_read);
  if (bytes == NULL || bytes_read != size) {
    if (bytes != NULL) g_free(bytes);
    return FALSE;
  }
  guint64 result = 0;
  for (guint i = 0; i < size; i++) result |= ((guint64) bytes[i]) << (8 * i);
  g_free(bytes);
  *value = result;
  return TRUE;
}

static gboolean effective_address(GumCpuContext *ctx, guint64 *mem, guint64 *address) {
  guint64 base = register_value(ctx, (guint) mem[0]);
  gint64 displacement = (gint64) mem[2];
  guint64 result = base + displacement;
  if ((displacement > 0 && result < base) || (displacement < 0 && result > base)) return FALSE;
  *address = result;
  return TRUE;
}

static void finalize_previous(TraceState *state, GumCpuContext *ctx) {
  if (state->header[7] == 0) return;
  guint event_index = (guint) state->header[7] - 1;
  guint64 *event = event_at(state, event_index);
  guint meta_index = (guint) event[1];
  guint64 *metadata = metadata_at(state, meta_index);
  for (guint i = 0; i < (guint) metadata[4]; i++) {
    guint reg = (guint) metadata[META_WRITES + i];
    guint width = (guint) metadata[META_WRITE_WIDTHS + i];
    guint64 value = register_value(ctx, reg);
    if (width == 32) value &= 0xffffffffULL;
    event[EVENT_REGS_AFTER + reg] = value;
  }
  for (guint i = 0; i < (guint) metadata[5]; i++) {
    guint64 *mem = &metadata[META_MEMORY + i * 6];
    if ((mem[4] & ACCESS_WRITE) == 0) continue;
    guint64 address = event[EVENT_MEMORY_ADDRESS + i];
    guint64 value = 0;
    if (address == 0 || !read_memory(address, (guint) mem[3], &value)) {
      state->header[8] |= FLAG_UNSUPPORTED;
      event[2] |= FLAG_UNSUPPORTED;
    } else event[EVENT_MEMORY_WRITE + i] = value;
  }
}

void capture(GumCpuContext *ctx, gpointer data) {
  guint64 *metadata = (guint64 *) data;
  TraceState *state = (TraceState *) (guintptr) metadata[7];
  guint64 pc = ctx->pc;
  if ((state->header[8] & FLAG_RETURNED) != 0) return;
  if ((state->header[8] & FLAG_STARTED) == 0) {
    if (pc != state->header[0]) { state->header[8] |= FLAG_UNSUPPORTED; return; }
    state->header[3] = ctx->sp;
    state->header[4] = ctx->x[0];
    state->header[8] |= FLAG_STARTED;
  }
  if (state->header[7] >= MAX_TRACE_EVENTS) {
    state->header[8] |= FLAG_OVERFLOW;
    return;
  }

  finalize_previous(state, ctx);
  guint event_index = (guint) state->header[7]++;
  guint64 *event = event_at(state, event_index);
  event[0] = pc;
  event[1] = metadata[8];
  event[2] = metadata[6];
  for (guint i = 0; i < 29; i++) event[EVENT_REGS + i] = ctx->x[i];
  event[EVENT_REGS + 29] = ctx->fp;
  event[EVENT_REGS + 30] = ctx->lr;
  event[EVENT_REGS + 31] = ctx->sp;
  event[EVENT_REGS + 32] = 0;

  for (guint i = 0; i < (guint) metadata[5]; i++) {
    guint64 *mem = &metadata[META_MEMORY + i * 6];
    guint64 address = 0;
    if (!effective_address(ctx, mem, &address) || address == 0) {
      state->header[8] |= FLAG_UNSUPPORTED; event[2] |= FLAG_UNSUPPORTED;
      continue;
    }
    event[EVENT_MEMORY_ADDRESS + i] = address;
    if ((mem[4] & ACCESS_READ) != 0) {
      guint64 value = 0;
      if (!read_memory(address, (guint) mem[3], &value)) {
        state->header[8] |= FLAG_UNSUPPORTED; event[2] |= FLAG_UNSUPPORTED;
      } else event[EVENT_MEMORY_READ + i] = value;
    }
  }
  if (metadata[1] == ARM64_INS_RET) {
    state->header[5] = ctx->x[0];
    state->header[8] |= FLAG_RETURNED;
  }
}

void transform(GumStalkerIterator *iterator, GumStalkerOutput *output, gpointer data) {
  TraceState *state = (TraceState *) data;
  const cs_insn *instruction;
  while (gum_stalker_iterator_next(iterator, &instruction)) {
    guint64 pc = instruction->address;
    if (pc >= state->header[0] && pc < state->header[1]) {
      if (gum_stalker_iterator_get_memory_access(iterator) != GUM_MEMORY_ACCESS_OPEN) {
        state->header[8] |= FLAG_UNSUPPORTED;
      } else {
        gint index = find_metadata(state, pc);
        if (index < 0) {
          if (state->header[6] >= MAX_META) state->header[8] |= FLAG_OVERFLOW;
          else {
            index = (gint) state->header[6]++;
            if (!build_metadata(state, metadata_at(state, (guint) index), (guint) index, instruction,
                gum_stalker_iterator_get_capstone(iterator))) state->header[8] |= FLAG_UNSUPPORTED;
          }
        }
        if (index >= 0) gum_stalker_iterator_put_callout(iterator, capture,
            metadata_at(state, (guint) index), NULL);
      }
    }
    gum_stalker_iterator_keep(iterator);
  }
}
`);

function u64(pointer) { return pointer.readU64().toString(); }
function offset(pointer) { return '0x' + pointer.toString(16); }
function hex(value) { return '0x' + value.toString(16); }
function regName(index) {
  if (index <= 30) return 'x' + index;
  if (index === 31) return 'sp';
  if (index === 32) return 'xzr';
  throw new Error('unsupported register index ' + index);
}
function normalizeAddress(address) {
  const stack = ptr('0x' + state.add(24).readU64().toString(16));
  const lower = stack.sub(%d), upper = stack.add(%d);
  if (address.compare(lower) >= 0 && address.compare(upper) < 0) {
    const displacement = address.sub(stack).toInt32();
    return 'stack:' + (displacement >= 0 ? '+' : '') + displacement;
  }
  const imageEnd = image.base.add(image.size);
  if (address.compare(image.base) >= 0 && address.compare(imageEnd) < 0)
    return 'image:' + offset(address.sub(image.base));
  throw new Error('memory access is outside the target image and bounded stack');
}
function normalizeValue(raw) {
  const value = ptr('0x' + raw.toString(16));
  try { return normalizeAddress(value); } catch (_) { return hex(raw); }
}

const main = image.findExportByName('main') || image.findExportByName('_main');
if (main === null) throw new Error('main entry is not discoverable in the owned macOS target');
const moduleObserver = Process.attachModuleObserver({
  onAdded(module) { if (!module.base.equals(image.base)) Stalker.exclude(module); }
});
const headerOffset = 0;
Interceptor.attach(main, {
  onEnter() { Stalker.follow(this.threadId, { transform: cm.transform, data: state }); },
  onLeave() {
    Stalker.unfollow(this.threadId);
    Stalker.flush();
    moduleObserver.detach();
    const flags = state.add(64).readU64().toNumber();
    const metadataCount = state.add(48).readU64().toNumber();
    const eventCount = state.add(56).readU64().toNumber();
    const metadataBase = state.add(HEADER_WORDS * 8);
    const eventsBase = metadataBase.add(MAX_META * META_WORDS * 8);
    const metaAt = i => metadataBase.add(i * META_WORDS * 8);
    const eventAt = i => eventsBase.add(i * EVENT_WORDS * 8);
    const decodedByOffset = {};
    for (const item of decoded) decodedByOffset[item.offset.toLowerCase()] = item;
    const observations = [];
    for (let i = 0; i < eventCount; i++) {
      const event = eventAt(i);
      const instructionIndex = event.add(8).readU64().toNumber();
      const meta = metaAt(instructionIndex);
      const pc = event.readPointer();
      const imageOffset = offset(pc.sub(image.base));
      const description = decodedByOffset[imageOffset.toLowerCase()];
      if (description === undefined) throw new Error('runtime instruction was absent from static preflight');
      const reads = {};
      const writes = {};
      const regArray = event.add(24);
      const afterArray = event.add(40 * 8);
      for (let j = 0; j < meta.add(24).readU64().toNumber(); j++) {
        const index = meta.add(9 * 8 + j * 8).readU64().toNumber();
        const width = meta.add(25 * 8 + j * 8).readU64().toNumber();
        let value = regArray.add(index * 8).readU64();
        if (width === 32) value = ptr('0x' + value.and(ptr('0xffffffff')).toString(16));
        reads['reg:' + regName(index)] = normalizeValue(value);
      }
      for (let j = 0; j < meta.add(32).readU64().toNumber(); j++) {
        const index = meta.add(41 * 8 + j * 8).readU64().toNumber();
        const width = meta.add(57 * 8 + j * 8).readU64().toNumber();
        let value = afterArray.add(index * 8).readU64();
        if (width === 32) value = ptr('0x' + value.and(ptr('0xffffffff')).toString(16));
        writes['reg:' + regName(index)] = normalizeValue(value);
      }
      const memoryCount = meta.add(40).readU64().toNumber();
      const memoryReads = [];
      const memoryWrites = [];
      for (let j = 0; j < memoryCount; j++) {
        const mem = meta.add(73 * 8 + j * 6 * 8);
        const width = mem.add(24).readU64().toNumber();
        const access = mem.add(32).readU64().toNumber();
        const address = event.add(36 * 8 + j * 8).readU64();
        const variable = 'memory:' + normalizeAddress(ptr('0x' + address.toString(16))) + ':' + width;
        if (access & 1) {
          const value = event.add(38 * 8 + j * 8).readU64();
          memoryReads.push({variable: variable, value: hex(value)});
          reads[variable] = hex(value);
        }
        if (access & 2) {
          const value = event.add(73 * 8 + j * 8).readU64();
          memoryWrites.push({variable: variable, value: hex(value)});
          writes[variable] = hex(value);
        }
      }
      observations.push({sequence: i + 1, imageRelativeOffset: imageOffset,
          assembly: description.text, mnemonic: description.mnemonic,
          reads: reads, writes: writes, memoryReads: memoryReads, memoryWrites: memoryWrites});
    }
    const entryRegisters = {};
    if (eventCount > 0) {
      const first = eventAt(0);
      const firstMeta = metaAt(first.add(8).readU64().toNumber());
      const regArray = first.add(24);
      const seen = {};
      for (let i = 0; i < metadataCount; i++) {
        const meta = metaAt(i);
        for (let j = 0; j < meta.add(24).readU64().toNumber(); j++) {
          const index = meta.add(9 * 8 + j * 8).readU64().toNumber();
          const width = meta.add(25 * 8 + j * 8).readU64().toNumber();
          if (index > 32 || seen[index]) continue;
          seen[index] = true;
          let value = regArray.add(index * 8).readU64();
          if (width === 32) value = ptr('0x' + value.and(ptr('0xffffffff')).toString(16));
          entryRegisters['reg:' + regName(index)] = normalizeValue(value);
        }
        for (let j = 0; j < meta.add(32).readU64().toNumber(); j++) {
          const index = meta.add(41 * 8 + j * 8).readU64().toNumber();
          const width = meta.add(57 * 8 + j * 8).readU64().toNumber();
          if (index > 32 || seen[index]) continue;
          seen[index] = true;
          let value = regArray.add(index * 8).readU64();
          if (width === 32) value = ptr('0x' + value.and(ptr('0xffffffff')).toString(16));
          entryRegisters['reg:' + regName(index)] = normalizeValue(value);
        }
      }
      // Address registers are dependencies too, even if Capstone omits them from regs_accessed.
      for (let i = 0; i < metadataCount; i++) {
        const meta = metaAt(i);
        for (let j = 0; j < meta.add(40).readU64().toNumber(); j++) {
          const index = meta.add(73 * 8 + j * 6 * 8).readU64().toNumber();
          if (index > 32 || seen[index]) continue;
          seen[index] = true;
          entryRegisters['reg:' + regName(index)] = normalizeValue(regArray.add(index * 8).readU64());
        }
      }
    }
    const status = flags === 12 ? 'ok' : 'instrumentation incomplete or unsupported';
    send({status: status, flags: flags, translatedInstructionCount: metadataCount,
      eventCount: eventCount, imageSize: image.size, imageUUID: image.uuid,
      functionOffset: offset(target.sub(image.base)), functionBytes: end.sub(target).toInt32(),
      rawArgumentX0: hex(state.add(32).readU64()),
      rawReturnX0: hex(state.add(40).readU64()), entryRegisters: entryRegisters,
      preflight: decoded, observations: observations,
      delivery: 'frida-stalker-cmodule-capstone-register-memory-prepost'});
  }
});
'''


def agent_for(request):
    return AGENT_TEMPLATE % (
        json.dumps({'functionOffset': request['function_offset'],
                    'functionBytes': request['function_bytes']}),
        MAX_MEMORY_RADIUS,
        MAX_MEMORY_RADIUS,
    )


def cleanup(device, session, pid, script):
    try:
        if script is not None:
            try:
                script.unload()
            except frida.InvalidOperationError:
                pass
    finally:
        try:
            if session is not None:
                try:
                    session.detach()
                except frida.InvalidOperationError:
                    pass
        finally:
            if pid is not None:
                try:
                    device.kill(pid)
                except frida.ProcessNotFoundError:
                    pass


def start_owner_watchdog(owner_pid, stop_event, target_spawn_complete, device, pid, done_event, owner_lost):
    def watch():
        while not stop_event.wait(0.05):
            if os.getppid() != owner_pid:
                for _ in range(100):
                    if target_spawn_complete.wait(0.05) or stop_event.is_set():
                        break
                if stop_event.is_set():
                    return
                owner_lost.set()
                try:
                    device.kill(pid)
                except frida.ProcessNotFoundError:
                    pass
                done_event.set()
                # If the main thread is blocked inside a Frida API call, do not leave
                # an orphan worker alive after its target has been stopped.
                for _ in range(20):
                    if stop_event.wait(0.05):
                        return
                os._exit(143)
                return

    thread = threading.Thread(target=watch, name="unbin-frida-owner-watchdog", daemon=True)
    thread.start()
    return thread


def run():
    request = json.loads(sys.argv[1])
    binary = request['binary']
    arguments = request['arguments']
    function_offset = request['function_offset']
    function_bytes = request['function_bytes']
    if (not os.path.isabs(binary) or not isinstance(arguments, list)
            or len(arguments) > MAX_ARGUMENTS
            or not all(isinstance(value, str) and '\0' not in value
                       and len(value.encode()) <= MAX_ARGUMENT_BYTES for value in arguments)
            or not isinstance(function_offset, str) or not function_offset.startswith('0x')
            or int(function_offset[2:], 16) < 0
            or not isinstance(function_bytes, int) or function_bytes < 4
            or function_bytes > MAX_FUNCTION_BYTES or function_bytes % 4 != 0):
        raise ValueError('invalid native trace request')
    signal.signal(signal.SIGTERM, lambda _signum, _frame: sys.exit(143))
    try:
        owner_pid = int(os.environ.get('UNBIN_FRIDA_OWNER_PID', os.getppid()))
    except ValueError as error:
        raise ValueError('invalid Frida worker owner PID') from error
    if owner_pid <= 1:
        raise ValueError('invalid Frida worker owner PID')
    stop_watchdog = threading.Event()
    target_spawn_complete = threading.Event()
    owner_lost = threading.Event()
    device = None
    pid = None
    session = None
    script = None
    watchdog = None
    done = threading.Event()
    received = []
    try:
        if os.getppid() != owner_pid:
            raise RuntimeError('coordinator exited before Frida target launch')
        device = frida.get_local_device()
        pid = device.spawn([binary] + arguments, stdio='pipe')
        target_spawn_complete.set()
        if os.getppid() != owner_pid:
            cleanup(device, None, pid, None)
            raise RuntimeError('coordinator exited during Frida target launch')
        watchdog = start_owner_watchdog(owner_pid, stop_watchdog, target_spawn_complete,
            device, pid, done, owner_lost)
        session = device.attach(pid)
        script = session.create_script(agent_for(request))

        def on_message(message, _data):
            received.append(message)
            if message.get('type') in ('send', 'error'):
                done.set()

        script.on('message', on_message)
        script.load()
        device.resume(pid)
        if not done.wait(15):
            raise RuntimeError('native trace did not complete within 15 seconds')
        if owner_lost.is_set():
            raise RuntimeError('coordinator exited during Frida native collection')
        message = received[-1]
        if message.get('type') != 'send':
            raise RuntimeError('instrumentation failed: ' + str(message.get('description', 'unknown')))
        payload = message['payload']
        if payload.get('status') != 'ok' or payload.get('flags') != 12:
            # FLAG_STARTED|FLAG_RETURNED (4|8) is the only successful terminal state.
            raise RuntimeError('native trace was unsupported or incomplete: '
                               + str(payload.get('status')) + ' flags=' + str(payload.get('flags')))
        if payload.get('delivery') != 'frida-stalker-cmodule-capstone-register-memory-prepost':
            raise RuntimeError('native trace delivery method mismatch')
        if not payload.get('observations'):
            raise RuntimeError('native trace lacks instruction observations')
        if payload['observations'][0]['imageRelativeOffset'] != payload['functionOffset']:
            raise RuntimeError('native trace did not begin at the selected function entry')
        if payload['observations'][-1]['mnemonic'] != 'ret':
            raise RuntimeError('native trace did not end at a concrete RET')
        if (payload['eventCount'] != len(payload['observations'])
                or payload['translatedInstructionCount'] != len(payload['preflight'])
                or payload['eventCount'] != len(payload['preflight'])
                or payload['translatedInstructionCount'] > MAX_INSTRUCTIONS
                or payload['eventCount'] > MAX_EVENTS):
            raise RuntimeError('native trace exceeded its bounded instruction/event contract')
        payload['fridaVersion'] = frida.__version__
        print(json.dumps(payload, sort_keys=True, separators=(',', ':')))
    finally:
        stop_watchdog.set()
        if watchdog is not None:
            watchdog.join(timeout=1)
        try:
            if device is not None:
                cleanup(device, session, pid, script)
        finally:
            frida.shutdown()


if __name__ == '__main__':
    try:
        run()
    except Exception as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
        sys.exit(1)
