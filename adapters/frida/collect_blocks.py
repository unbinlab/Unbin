#!/usr/bin/env python3
"""Bounded single-function local Stalker worker; caller must authorize execution.

The target is not sandboxed. This adapter reports observations, not complete coverage.
"""
import json
import os
import signal
import sys
import threading
import time

from frida_cache_scope import prepare_frida_cache
from frida_process_guard import capture_spawned_process, terminate_spawned_process

_worker_started_at = time.monotonic()


def note_phase(name):
    """Emit a bounded, argument-free breadcrumb for diagnosing a hung Frida API call."""
    elapsed_ms = int((time.monotonic() - _worker_started_at) * 1000)
    print(f'REVO_FRIDA_PHASE {elapsed_ms}ms {name}', file=sys.stderr, flush=True)


prepare_frida_cache()
note_phase('frida-import-begin')
import frida
note_phase('frida-import-ready')

AGENT = r'''
const cfg = %s;
const image = Process.enumerateModules()[0];
if (Process.arch !== 'arm64') throw new Error('ARM64 target required');
const target = image.findExportByName(cfg.symbol);
if (target === null) throw new Error('selected exported function not found');
const maxBlocks = 4096;
const hashSize = 8192;
const metadataSize = 32 + maxBlocks * 8 + hashSize * 8 + hashSize * 4;
const state = Memory.alloc(metadataSize + maxBlocks * 8);
state.writeByteArray(new Uint8Array(metadataSize).fill(0));
state.writePointer(image.base);
state.add(8).writePointer(image.base.add(image.size));
state.add(metadataSize).writeByteArray(new Uint8Array(maxBlocks * 8).fill(0xff));
let followed = false;
let rawArgumentX0 = null;
let rawReturnX0 = null;
let functionEntryOffset = null;
const cm = new CModule(`
#include <gum/gumstalker.h>
#include <capstone.h>
#include <stdint.h>

#define MAX_BLOCKS 4096
#define HASH_SIZE 8192
#define MAX_TRANSLATED_BLOCKS 65536
typedef struct {
  uintptr_t base;
  uintptr_t end;
  guint count;
  guint transform_count;
  guint overflow;
  guint untracked_blocks;
  guint64 offsets[MAX_BLOCKS];
  guint64 keys[HASH_SIZE];
  guint values[HASH_SIZE];
} TraceState;

static gint slot_for_offset(TraceState *trace, guint64 offset) {
  guint64 key = offset + 1;
  guint slot = (guint) ((offset >> 2) * 11400714819323198485ULL) & (HASH_SIZE - 1);
  for (guint probe = 0; probe < HASH_SIZE; probe++) {
    guint64 found = trace->keys[slot];
    if (found == key) return (gint) trace->values[slot];
    if (found == 0) {
      if (trace->count >= MAX_BLOCKS) { trace->overflow = 1; return -1; }
      guint assigned = trace->count++;
      trace->offsets[assigned] = offset;
      trace->keys[slot] = key;
      trace->values[slot] = assigned;
      return (gint) assigned;
    }
    slot = (slot + 1) & (HASH_SIZE - 1);
  }
  trace->overflow = 1;
  return -1;
}

void transform(GumStalkerIterator *iterator, GumStalkerOutput *output, gpointer data) {
  const cs_insn *instruction;
  gboolean first = TRUE;
  TraceState *trace = (TraceState *) ((guint8 *) data - sizeof(TraceState));
  while (gum_stalker_iterator_next(iterator, &instruction)) {
    if (first) {
      first = FALSE;
      uintptr_t address = (uintptr_t) instruction->address;
      if (address >= trace->base && address < trace->end) {
        trace->transform_count++;
        if (trace->transform_count > MAX_TRANSLATED_BLOCKS) {
          trace->overflow = 1;
        } else if (gum_stalker_iterator_get_memory_access(iterator) != GUM_MEMORY_ACCESS_OPEN) {
          trace->untracked_blocks++;
        } else {
          guint64 offset = (guint64) (address - trace->base);
          gint block_slot = slot_for_offset(trace, offset);
          arm64_reg data_reg = (arm64_reg) gum_stalker_iterator_get_user_data_reg(iterator);
          if (block_slot >= 0 && (guint) (block_slot * 8) <= 32760) {
            gum_arm64_writer_put_str_reg_reg_offset(output->writer.arm64,
                ARM64_REG_XZR, data_reg, (guint) block_slot * 8);
          } else if (block_slot >= 0) {
            trace->overflow = 1;
          }
        }
      }
    }
    gum_stalker_iterator_keep(iterator);
  }
}
`);
const moduleObserver = Process.attachModuleObserver({
  onAdded(module) {
    if (!module.base.equals(image.base)) Stalker.exclude(module);
  }
});
Interceptor.attach(target, {
  onEnter() {
    if (followed) return;
    rawArgumentX0 = this.context.x0.toString();
    followed = true;
    this.following = true;
    functionEntryOffset = target.sub(image.base).toString();
    Stalker.follow(this.threadId, { transform: cm.transform, data: state.add(metadataSize) });
  },
  onLeave(retval) {
    if (!this.following) return;
    rawReturnX0 = retval.toString();
    Stalker.unfollow(this.threadId);
    Stalker.flush();
    moduleObserver.detach();
    const count = state.add(16).readU32();
    const candidates = [];
    for (let i = 0; i < count; i++) {
      candidates.push('0x' + state.add(32 + i * 8).readU64().toString(16));
    }
    const bytes = new Uint8Array(state.add(metadataSize).readByteArray(count * 8));
    const offsets = [];
    for (let slot = 0; slot < count; slot++) {
      let zero = true;
      for (let byte = 0; byte < 8; byte++) {
        if (bytes[slot * 8 + byte] !== 0) { zero = false; break; }
      }
      if (zero) offsets.push(candidates[slot]);
    }
    send({offsets: offsets, overflow: state.add(24).readU32() !== 0,
          untrackedBlocks: state.add(28).readU32(), imageSize: image.size, rawReturnX0: rawReturnX0,
          rawArgumentX0: rawArgumentX0, functionEntryOffset: functionEntryOffset});
  }
});
'''

def cleanup(identity):
    if identity is None:
        raise RuntimeError('refusing target cleanup without a verified Frida spawn identity')
    stopped = terminate_spawned_process(identity)
    note_phase('target-termination-complete' if stopped else 'target-already-exited-or-pid-reused')


def start_owner_watchdog(owner_pid, stop_event, identity, done_event, owner_lost):
    def watch():
        while not stop_event.wait(0.05):
            if os.getppid() != owner_pid:
                owner_lost.set()
                note_phase('owner-lost-target-cleanup-begin')
                while not stop_event.is_set():
                    try:
                        terminate_spawned_process(identity)
                        note_phase('owner-lost-target-cleanup-complete')
                        break
                    except Exception as error:
                        note_phase(f'owner-lost-target-cleanup-retry {type(error).__name__}')
                        if stop_event.wait(0.5):
                            return
                done_event.set()
                # If the main thread is blocked in a Frida API call, do not strand
                # this worker until the exact spawned target has been stopped.
                for _ in range(20):
                    if stop_event.wait(0.05):
                        return
                os._exit(143)
                return

    thread = threading.Thread(target=watch, name='unbin-frida-owner-watchdog', daemon=True)
    thread.start()
    return thread


def run():
    request = json.loads(sys.argv[1])
    binary, args, symbol = request['binary'], request['arguments'], request['symbol']
    if (not os.path.isabs(binary) or not isinstance(args, list) or len(args) > 32
            or not all(isinstance(x, str) and '\0' not in x and len(x.encode()) <= 4096 for x in args)
            or not isinstance(symbol, str) or not symbol or len(symbol.encode()) > 512):
        raise ValueError('invalid trace request')
    # Turn SIGTERM into a Python exception so finally cleans up the spawned target.
    def terminate(_signum, _frame):
        raise SystemExit(143)
    signal.signal(signal.SIGTERM, terminate)
    try:
        owner_pid = int(os.environ.get('UNBIN_FRIDA_OWNER_PID', os.getppid()))
    except ValueError as error:
        raise ValueError('invalid Frida worker owner PID') from error
    if owner_pid <= 1:
        raise ValueError('invalid Frida worker owner PID')
    phase = 'get local device'
    device = None
    pid = None
    session = None
    target_identity = None
    watchdog = None
    stop_watchdog = threading.Event()
    owner_lost = threading.Event()
    done = threading.Event()
    received = []
    try:
        note_phase('get-local-device-begin')
        device = frida.get_local_device()
        note_phase('get-local-device-ready')
        if os.getppid() != owner_pid:
            raise RuntimeError('coordinator exited before Frida target launch')
        phase = 'spawn suspended target'
        note_phase('spawn-suspended-begin')
        pid = device.spawn([binary] + args, stdio='pipe')
        note_phase(f'spawn-suspended-returned pid={pid}')
        target_identity = capture_spawned_process(pid, binary)
        note_phase('spawned-target-identity-verified')
        if os.getppid() != owner_pid:
            cleanup(target_identity)
            raise RuntimeError('coordinator exited during Frida target launch')
        watchdog = start_owner_watchdog(owner_pid, stop_watchdog, target_identity, done, owner_lost)
        phase = f'attach suspended target pid {pid} and initialize dyld'
        note_phase(f'attach-suspended-begin pid={pid}')
        session = device.attach(pid)
        note_phase('attach-suspended-ready')
        if os.getppid() != owner_pid:
            cleanup(target_identity)
            raise RuntimeError('coordinator exited during Frida target launch')
        phase = 'create instrumentation script'
        note_phase('create-script-begin')
        script = session.create_script(AGENT % json.dumps({'symbol': symbol}))
        note_phase('create-script-ready')
        def on_message(message, _data):
            received.append(message)
            done.set()
        script.on('message', on_message)
        phase = 'load instrumentation script'
        note_phase('load-script-begin')
        script.load()
        note_phase('load-script-ready')
        phase = 'resume target'
        note_phase('resume-target-begin')
        device.resume(pid)
        note_phase('resume-target-ready')
        phase = 'wait for selected function trace'
        note_phase('wait-for-trace-begin')
        if not done.wait(10):
            raise RuntimeError('selected function did not produce a trace within 10 seconds')
        note_phase('wait-for-trace-ready')
        if owner_lost.is_set():
            raise RuntimeError('coordinator exited during Frida block collection')
        if not received:
            raise RuntimeError('Frida target was stopped by its owner watchdog before a trace arrived')
        message = received[-1]
        if message.get('type') != 'send':
            raise RuntimeError('instrumentation failed: ' + str(message.get('description', 'unknown')))
        payload = message['payload']
        if payload['overflow'] or payload['untrackedBlocks'] != 0 or not payload['offsets']:
            raise RuntimeError('trace is empty, overflowed, or contains untracked code blocks')
        raw_return = payload['rawReturnX0']
        if not isinstance(raw_return, str) or not raw_return.startswith('0x'):
            raise RuntimeError('selected function did not return a raw ARM64 x0 value')
        int(raw_return[2:], 16)
        raw_argument = payload['rawArgumentX0']
        if not isinstance(raw_argument, str) or not raw_argument.startswith('0x'):
            raise RuntimeError('selected function activation has no raw ARM64 x0 argument')
        int(raw_argument[2:], 16)
        entry_offset = payload['functionEntryOffset']
        if not isinstance(entry_offset, str) or not entry_offset.startswith('0x'):
            raise RuntimeError('selected function activation has no image-relative entry offset')
        int(entry_offset[2:], 16)
        print(json.dumps({'version': frida.__version__, 'offsets': payload['offsets'],
                          'imageSize': payload['imageSize'], 'overflow': payload['overflow'],
                          'untrackedBlocks': payload['untrackedBlocks'],
                          'rawReturnX0': raw_return,
                          'rawArgumentX0': raw_argument,
                          'functionEntryOffset': entry_offset,
                          'eventDelivery': 'cmodule-inline-basic-block-coverage'}))
    except Exception as error:
        raise RuntimeError(f'Frida phase "{phase}" failed: {type(error).__name__}: {error}') from error
    finally:
        note_phase('cleanup-begin')
        stop_watchdog.set()
        if watchdog is not None:
            watchdog.join(timeout=1)
        try:
            cleanup(target_identity)
        finally:
            frida.shutdown()
        note_phase('cleanup-ready')


if __name__ == '__main__':
    try:
        run()
    except Exception as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
        sys.exit(1)
