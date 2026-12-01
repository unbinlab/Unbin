#include <stdlib.h>
#include <stdint.h>

__attribute__((noinline)) static int target(int value) {
    if (value > 7 && value % 4 == 2) return 42;
    return 0;
}

__attribute__((noinline)) static int signedTarget(int value) {
    if (value < -3 && value >= -8) return 43;
    return 0;
}

__attribute__((noinline)) static int signedMinusOneTarget(int32_t value) {
    if (value == -1 && value < 0) return 44;
    return 0;
}

__attribute__((noinline)) static int unsignedAllOnesTarget(uint32_t value, uint64_t zero) {
    if (value == UINT32_MAX && value < zero) return 45;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (argv[1][0] == 's') return signedTarget(atoi(argv[2])) == 43 ? 0 : 1;
    if (argv[1][0] == 'b') return signedMinusOneTarget(-1) == 44 && unsignedAllOnesTarget(UINT32_MAX, 0) == 0 ? 0 : 1;
    return target(atoi(argv[1])) == 42 ? 0 : 1;
}
