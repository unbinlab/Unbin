#import <Foundation/Foundation.h>

@interface UnbinFixture : NSObject
- (NSInteger)transformedValue:(NSInteger)value;
@end

@implementation UnbinFixture
- (NSInteger)transformedValue:(NSInteger)value {
    return value == 41 ? 42 : value + 1;
}
@end

int main(void) {
    @autoreleasepool {
        return (int)[[UnbinFixture new] transformedValue:41];
    }
}
