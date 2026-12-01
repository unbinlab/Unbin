#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) long long target(int8_t value) {
    if (value < 0) {
        return (long long)value * value + 3;
    }
    return (long long)value * value + 3;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        puts("0");
        return 0;
    }
    long long input = strtoll(argv[1], NULL, 10);
    printf("%lld\n", target((int8_t)input));
    return 0;
}
