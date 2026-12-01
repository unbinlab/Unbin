#include <stdlib.h>

__attribute__((noinline)) static int low_path(void) {
    volatile int marker = 11;
    return marker;
}

__attribute__((noinline)) static int high_path(void) {
    volatile int marker = 23;
    return marker;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    long value = strtol(argv[1], NULL, 10);
    if (value > 5) return high_path() == 23 ? 0 : 1;
    return low_path() == 11 ? 0 : 1;
}
