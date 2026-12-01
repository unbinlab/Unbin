.text
.globl _study_target
.p2align 2
_study_target:
  add x9, x0, #4
  add x9, x9, #1
  str x9, [x1]
  ldr x10, [x1]
  eor x0, x10, x0
  ret
