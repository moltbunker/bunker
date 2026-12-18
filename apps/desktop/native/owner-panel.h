#import <Cocoa/Cocoa.h>

// Compiled into the independent signer. The only input is the validated
// request. No client can provide dialog text, markup or an approval result.
@interface OwnerPanel : NSPanel
@property(nonatomic, readonly) NSSecureTextField *phrase;
@property(nonatomic, readonly) NSSecureTextField *repeat;
- (instancetype)initWithRequest:(char **)argv;
- (void)showInvalidPhrase;
@end
