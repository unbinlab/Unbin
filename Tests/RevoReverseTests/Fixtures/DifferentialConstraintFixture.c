#include <stdlib.h>

__attribute__((noinline, used)) static int idle_action(void) {
    volatile int result = 3;
    return result;
}

static __attribute__((noinline, used)) int handle_action(int value) {
    if (value == 13) {
        return 21;
    }
    return 5;
}

int main(int argc, char **argv) {
    if (argc > 1) {
        return handle_action(atoi(argv[1])) == 21 ? 0 : 1;
    }
    return idle_action() == 3 ? 0 : 1;
}
