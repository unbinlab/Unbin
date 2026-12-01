.text
.globl _slice_target
.p2align 2
_slice_target:
    cmp x0, #0
    b.ne L_nonzero
    mov x0, #7
    ret
L_nonzero:
    add x0, x0, #5
    ret

.globl _stack_slice_target
.p2align 2
_stack_slice_target:
    sub sp, sp, #16
    str x0, [sp, #8]
    ldr x8, [sp, #8]
    add x0, x8, #5
    add sp, sp, #16
    ret

.globl _call_helper
.p2align 2
_call_helper:
    add x0, x0, #4
    ret

.globl _call_slice_target
.p2align 2
_call_slice_target:
    stp x29, x30, [sp, #-16]!
    bl _call_helper
    ldp x29, x30, [sp], #16
    add x0, x0, #2
    ret

.globl _call_depth_target
.p2align 2
_call_depth_target:
    stp x29, x30, [sp, #-16]!
    bl _call_depth_target
    ldp x29, x30, [sp], #16
    ret
