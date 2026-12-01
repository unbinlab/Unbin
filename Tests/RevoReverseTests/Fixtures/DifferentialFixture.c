#include <string.h>

__attribute__((noinline)) static int idle_action(void) {
    volatile int result = 11;
    return result;
}

__attribute__((noinline)) static int tap_action(void) {
    volatile int result = 23;
    return result;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "tap") == 0) {
        return tap_action() == 23 ? 0 : 1;
    }
    return idle_action() == 11 ? 0 : 1;
}
