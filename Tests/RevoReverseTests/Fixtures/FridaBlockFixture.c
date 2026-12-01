#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>

__attribute__((noinline, used)) int study_target(int x) {
    if (x == 7) return x + 10;
    return x - 1;
}

__attribute__((noinline, used)) int straight_target(int x) {
    volatile int value = x;
    value += 3;
    value *= 7;
    return value;
}

int main(int argc, char **argv) {
    int value = argc > 1 ? atoi(argv[1]) : 0;
    if (value == 99) {
        if (argc > 2) { FILE *f = fopen(argv[2], "w"); if (f) { fprintf(f, "%d", getpid()); fclose(f); } }
        sleep(30);
    }
    int study = study_target(value);
    int straight = straight_target(value);
    return study == 17 && straight == value * 7 + 21 ? 0 : 1;
}
