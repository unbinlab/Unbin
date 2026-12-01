#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) long long reference_function(long long x) {
    return x * x + 3;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    printf("%lld\n", reference_function(strtoll(argv[1], NULL, 10)));
    return 0;
}
