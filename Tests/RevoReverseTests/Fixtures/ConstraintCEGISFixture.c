#include <stdio.h>
#include <stdlib.h>

static volatile int branch_observations;

__attribute__((noinline)) long long target(long long value) {
    if (value > 7 && value % 4 == 2) {
        branch_observations++;
    }
    return value * value + 3;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    printf("%lld\n", target(strtoll(argv[1], NULL, 10)));
    return 0;
}
