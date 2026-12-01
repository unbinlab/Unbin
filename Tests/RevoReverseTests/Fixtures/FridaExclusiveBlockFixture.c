#include <unistd.h>

static int counter;

__attribute__((noinline, used)) int study_target(int increment) {
    int oldValue, updatedValue, status;
    __asm__ volatile(
        "1: ldaxr %w0, [%3]\n"
        "add %w1, %w0, %w4\n"
        "stlxr %w2, %w1, [%3]\n"
        "cbnz %w2, 1b"
        : "=&r"(oldValue), "=&r"(updatedValue), "=&r"(status)
        : "r"(&counter), "r"(increment)
        : "memory");
    return oldValue;
}

int main(int argc, char **argv) {
    int result = study_target(argc);
    usleep(1000000);
    return result;
}
