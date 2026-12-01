extern unsigned long slice_target(unsigned long value);
extern unsigned long stack_slice_target(unsigned long value);
extern unsigned long call_slice_target(unsigned long value);

int main(void) {
    return slice_target(13) == 18 && slice_target(0) == 7 &&
        stack_slice_target(13) == 18 && stack_slice_target(0) == 5 &&
        call_slice_target(13) == 19 && call_slice_target(0) == 6 ? 0 : 1;
}
