.text
.globl _study_target
.p2align 2
_study_target:
  cbz x0, Lzero
  mov x0, #1
  ret
Lzero:
  mov x0, #2
  ret
