#include <stdint.h>
#include <stdio.h>

extern uint64_t study_target(uint64_t value, uint64_t *stored);

int main(int argc, char **argv) {
    if (argc > 1) {
        FILE *ledger = fopen(argv[1], "a");
        if (ledger != NULL) {
            fputs("run\n", ledger);
            fclose(ledger);
        }
    }
    uint64_t stored = 0;
    volatile uint64_t result = study_target(13, &stored);
    return result == 0x1f && stored == 18 ? 0 : 1;
}
