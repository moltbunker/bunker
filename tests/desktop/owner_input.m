// Linked into a disposable helper only. Exercise the real secure fields
// and the normal confirmation button without using a live vault.
#import <Cocoa/Cocoa.h>
#import <CommonCrypto/CommonDigest.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <sys/stat.h>
#include <unistd.h>

static void fillFields(NSView *view, NSString *phrase, NSMutableArray<NSButton *> *actions) {
    if ([view isKindOfClass:NSSecureTextField.class]) {
        ((NSSecureTextField *)view).stringValue = phrase;
    } else if ([view isKindOfClass:NSButton.class]) {
        NSButton *button = (NSButton *)view;
        if ([@[@"Create vault", @"Read public key", @"Sign"]
             containsObject:button.title])
            [actions addObject:button];
    }
    for (NSView *child in view.subviews) fillFields(child, phrase, actions);
}

static NSButton *findButton(NSView *view, NSString *title) {
    if ([view isKindOfClass:NSButton.class] && [((NSButton *)view).title isEqualToString:title])
        return (NSButton *)view;
    for (NSView *child in view.subviews) {
        NSButton *found = findButton(child, title);
        if (found) return found;
    }
    return nil;
}

@interface OwnerFixture : NSObject
@end
@implementation OwnerFixture
+ (void)load {
    @autoreleasepool {
        NSArray<NSString *> *args = NSProcessInfo.processInfo.arguments;
        if (args.count != 3 && args.count != 7) _exit(10);
        NSString *action = args[1];
        BOOL fresh = [action isEqualToString:@"init-new"];
        if (args.count == 3 ? !(fresh || [action isEqualToString:@"public-key"]) :
            ![@[@"approve-wasm", @"activate-wasm"] containsObject:action]) _exit(11);
        NSString *vault = args[2];
        // NSString path standardization rewrites /private/tmp to /tmp once
        // the vault exists. Pin the real fixture parent for every invocation.
        NSString *parent = vault.stringByDeletingLastPathComponent;
        NSString *work = parent.stringByDeletingLastPathComponent;
        NSString *checked = fresh ? work : parent;
        NSString *fixture = [work stringByAppendingString:@"/native/bunker-owner"];
        struct stat st;
        char real[PATH_MAX];
        if (![vault.lastPathComponent isEqualToString:@"owner.vault"] ||
            ![parent.lastPathComponent isEqualToString:@"owner"] ||
            ![parent.stringByDeletingLastPathComponent.lastPathComponent hasPrefix:@"bunker-package-"] ||
            ![parent.stringByDeletingLastPathComponent.stringByDeletingLastPathComponent
              isEqualToString:@"/private/tmp"]) _exit(12);
        char exe[PATH_MAX];
        uint32_t size = sizeof exe;
        if (_NSGetExecutablePath(exe, &size) || !realpath(exe, real) ||
            strcmp(real, fixture.fileSystemRepresentation)) _exit(13);
        if (!realpath(checked.fileSystemRepresentation, real) ||
            strcmp(real, checked.fileSystemRepresentation) ||
            (fresh && (lstat(parent.fileSystemRepresentation, &st) == 0 || errno != ENOENT))) _exit(14);
        // Only the action name is needed to count native decisions.
        NSString *audit = [work stringByAppendingString:@"/native/decisions"];
        int fd = open(audit.fileSystemRepresentation,
                      O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW_ANY | O_NONBLOCK | O_CLOEXEC, 0600);
        NSData *line = [[action stringByAppendingString:@"\n"] dataUsingEncoding:NSASCIIStringEncoding];
        if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
            st.st_uid != geteuid() || (st.st_mode & 07777) != 0600 ||
            write(fd, line.bytes, line.length) != (ssize_t)line.length) _exit(15);
        close(fd);
        // Derive disposable test text from the unique fixture location.
        // No real passphrase is needed or written to disk.
        unsigned char digest[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(vault.UTF8String, (CC_LONG)strlen(vault.UTF8String), digest);
        NSString *phrase = [[NSData dataWithBytes:digest length:sizeof digest]
                            base64EncodedStringWithOptions:0];
        // The fixture leaves native/cancel-once beside the owner folder to
        // make the next prompt choose Cancel, exactly as a person would.
        NSString *cancelOnce = [work stringByAppendingString:@"/native/cancel-once"];
        // Wait for the default field editor and any AppKit focus change
        // before filling. A field reset during modal presentation can drop
        // an edit performed on the very first run-loop tick.
        __block unsigned ticks = 0;
        NSTimer *timer = [NSTimer timerWithTimeInterval:0.25 repeats:YES block:^(NSTimer *t) {
            NSWindow *window = NSApp.modalWindow;
            if (++ticks >= 24) {
                [t invalidate];
                [NSApp abortModal];
                return;
            }
            if (!window || !window.isVisible || ticks < 3 || ticks % 3 != 0) return;
            if (unlink(cancelOnce.fileSystemRepresentation) == 0) {
                [t invalidate];
                [findButton(window.contentView, @"Cancel") performClick:nil];
                return;
            }
            NSButton *next = findButton(window.contentView, @"Continue");
            if (next && args.count == 7) {
                [next performClick:nil];
                return;
            }
            [window makeFirstResponder:nil];
            NSMutableArray<NSButton *> *actions = [NSMutableArray array];
            fillFields(window.contentView, phrase, actions);
            if (actions.count == 1) [actions.firstObject performClick:nil];
        }];
        [NSRunLoop.mainRunLoop addTimer:timer forMode:NSModalPanelRunLoopMode];
    }
}
@end
