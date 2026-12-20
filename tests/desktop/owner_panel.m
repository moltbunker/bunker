// This test never orders a window or handles user input. An optional
// integration check uses a fresh temporary vault and the packaged authority.
#define main unusedSignerMain
#import "../../apps/desktop/native/owner.m"
#undef main
#include <assert.h>

typedef enum { Approve, Cancel, Escape, Return, Close, Retry, Abort } Decision;

@interface PanelTestApp : NSApplication
@property(nonatomic) Decision decision;
@property(nonatomic) BOOL cancelDuringReview;
@property(nonatomic) NSUInteger attempts;
@property(nonatomic) NSModalResponse response;
@property(nonatomic, weak) NSWindow *activePanel;
@end

static NSString *const owner = @"1494189cbe6301d3b3e061740590b7f760b45983a5824be997dac643c8167285";
static NSString *const release = @"ae7735a991f5bfc9be87364c2da5440a3396ca48c17ae1d7337dbab608b9857d";
static NSString *const component = @"431b6d79e87cccf03da0a4001b7cfc960c6db6e15de453ed47b32dc9dc9ddca0";

static void snapshot(OwnerPanel *panel, NSString *folder, NSString *name) {
    if (!folder) return;
    NSView *view = panel.contentView;
    NSBitmapImageRep *bitmap = [view bitmapImageRepForCachingDisplayInRect:view.bounds];
    [view cacheDisplayInRect:view.bounds toBitmapImageRep:bitmap];
    NSData *picture = [bitmap representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
    assert(picture.length && [picture writeToFile:[folder stringByAppendingPathComponent:name] atomically:YES]);
}

static NSButton *button(OwnerPanel *panel, NSString *title) {
    for (NSView *v in panel.contentView.subviews)
        if ([v isKindOfClass:NSButton.class] && [((NSButton *)v).title isEqual:title]) return (NSButton *)v;
    return nil;
}

static void advance(PanelTestApp *app, OwnerPanel *panel) {
    app.activePanel = panel;
    app.response = NSModalResponseAbort;
    NSButton *next = button(panel, @"Continue");
    assert(next && !button(panel, @"Sign") && !panel.phrase.window);
    assert([next sendAction:next.action to:next.target]);
    assert(app.response == NSModalResponseAbort && panel.phrase.window == panel);
    assert(button(panel, @"Sign") && !button(panel, @"Continue"));
}

static void checkLayout(OwnerPanel *panel, char **request, BOOL review) {
    BOOL create = !strcmp(request[1], "init");
    BOOL releaseStep = !strcmp(request[1], "approve-wasm");
    BOOL signing = releaseStep || !strcmp(request[1], "activate-wasm");
    assert(panel && !panel.isVisible && !panel.restorable && panel.canBecomeKeyWindow);
    if (review) {
        assert(signing && panel.initialFirstResponder == button(panel, @"Cancel"));
        assert(!panel.phrase.window && button(panel, @"Continue") && !button(panel, @"Sign"));
    } else {
        assert(panel.initialFirstResponder == panel.phrase && !button(panel, @"Continue"));
        NSPoint padding = NSMakePoint(NSMinX(panel.phrase.frame)-6, NSMidY(panel.phrase.frame));
        assert([panel.contentView hitTest:[panel.contentView convertPoint:padding toView:panel.contentView.superview]] == panel.phrase);
        assert([panel.phrase isKindOfClass:NSSecureTextField.class]);
        assert(create == [panel.repeat isKindOfClass:NSSecureTextField.class]);
        if (signing) {
            assert(NSWidth(panel.frame) == 420 && NSHeight(panel.frame) < 280);
            assert([panel.phrase.accessibilityLabel isEqual:@"Passphrase"]);
            assert([button(panel, @"Sign").accessibilityLabel isEqual:releaseStep ? @"Sign release" : @"Sign activation"]);
        }
    }
    assert([panel.defaultButtonCell.title isEqual:@"Cancel"]);
    NSUInteger pins = 0, buttons = 0, marks = 0, fields = 0;
    BOOL vault = NO, unlock = NO, pass = NO;
    NSArray *titles = @[@"Owner public key", @"Release SHA-256",
                        releaseStep ? @"Component SHA-256" : @"Activation SHA-256"];
    NSString *previous = nil;
    for (NSView *v in panel.contentView.subviews) {
        assert(NSContainsRect(panel.contentView.bounds, v.frame));
        if ([v isKindOfClass:NSButton.class]) buttons++;
        if ([v isKindOfClass:NSImageView.class] && ((NSImageView *)v).image.valid) marks++;
        if ([v isKindOfClass:NSSecureTextField.class]) fields++;
        if ([v isKindOfClass:NSScrollView.class]) {
            NSTextField *path = (NSTextField *)((NSScrollView *)v).documentView;
            assert(path.selectable && [path.stringValue isEqual:@(request[2])]);
            vault = YES;
        }
        if (![v isKindOfClass:NSTextField.class]) continue;
        NSTextField *f = (NSTextField *)v;
        if ([f.stringValue isEqual:@"Unlock your owner key"]) unlock = YES;
        if ([f.stringValue isEqual:@"Passphrase"]) pass = YES;
        if (f.selectable && [f.stringValue isEqual:@(request[2])]) vault = YES;
        if (f.selectable && f.stringValue.length == 64) {
            assert(pins < 3 && [previous isEqual:titles[pins]]);
            assert([f.stringValue isEqual:@(request[3+pins])]);
            assert(f.font.pointSize >= 12 && f.intrinsicContentSize.width <= NSWidth(f.bounds));
            pins++;
        }
        previous = f.stringValue;
    }
    assert(buttons == 2 && marks == 1 && pins == (review ? 3 : 0));
    assert(fields == (review ? 0 : create ? 2 : 1));
    assert(vault == (review || !signing));
    if (signing && !review) assert(unlock && pass);
}

@implementation PanelTestApp
- (NSWindow *)modalWindow { return self.activePanel; }
- (void)stopModalWithCode:(NSModalResponse)code { self.response = code; }
- (NSModalResponse)runModalForWindow:(NSWindow *)window {
    OwnerPanel *panel = (OwnerPanel *)window;
    self.activePanel = panel;
    assert(!panel.isVisible && !panel.phrase.stringValue.length && !panel.repeat.stringValue.length);
    assert(++_attempts <= 2);
    self.response = NSModalResponseAbort;
    if (self.cancelDuringReview) {
        assert(button(panel, @"Continue") && !panel.phrase.window);
    } else {
        if (button(panel, @"Continue")) {
            assert(_attempts == 1);
            advance(self, panel);
        }
        BOOL invalid = self.decision == Retry && _attempts == 1;
        NSString *phrase = @"test-only-123456";
        panel.phrase.stringValue = invalid && !panel.repeat ? @"too short" : phrase;
        panel.repeat.stringValue = invalid ? @"different-123456" : phrase;
    }
    if (self.decision == Abort) return NSModalResponseAbort;
    if (self.decision == Close) {
        [panel performClose:nil];
    } else if (self.decision == Escape || self.decision == Return) {
        NSString *key = self.decision == Escape ? @"\e" : @"\r";
        NSEvent *event = [NSEvent keyEventWithType:NSEventTypeKeyDown location:NSZeroPoint
            modifierFlags:0 timestamp:0 windowNumber:0 context:nil characters:key
            charactersIgnoringModifiers:key isARepeat:NO keyCode:self.decision == Escape ? 53 : 36];
        assert([panel performKeyEquivalent:event]);
    } else {
        for (NSView *v in panel.contentView.subviews) {
            if (![v isKindOfClass:NSButton.class]) continue;
            NSButton *button = (NSButton *)v;
            if ([button.title isEqual:@"Cancel"] == (self.decision == Cancel)) {
                assert([button sendAction:button.action to:button.target]);
                break;
            }
        }
    }
    assert(self.response != NSModalResponseAbort);
    return self.response;
}
@end

// Only a private scratch directory can host this check. Create a fresh
// vault without accepting any caller-selected vault path.
static void exerciseAuthority(PanelTestApp *app) {
    NSString *work = NSFileManager.defaultManager.currentDirectoryPath;
    assert([work.stringByDeletingLastPathComponent isEqual:@"/private/tmp"]);
    assert([work.lastPathComponent hasPrefix:@"bunker-panel-"] && privateDirectory(work));
    const char *path = [work stringByAppendingPathComponent:@"bunker-authority"].fileSystemRepresentation;
    assert(verifiedSibling(path));
    char vault[PATH_MAX];
    assert(snprintf(vault, sizeof vault, "%s/owner.vault", work.fileSystemRepresentation) < PATH_MAX);
    struct stat info;
    assert(lstat(vault, &info) == -1 && errno == ENOENT);
    for (NSString *action in @[@"init", @"public-key"]) {
        char *request[] = {"test", (char *)action.UTF8String, vault, NULL};
        unsigned char buffer[PhraseLimit + 1] = {0};
        app.attempts = 0;
        app.decision = Approve;
        size_t length = prompt(request, buffer);
        assert(length && !invoke(path, request, buffer, length));
        for (size_t i = 0; i < sizeof buffer; ++i) assert(!buffer[i]);
    }
}

int main(int argc, char **argv) {
    @autoreleasepool {
        PanelTestApp *app = [PanelTestApp sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyProhibited];
        assert(app.activationPolicy == NSApplicationActivationPolicyProhibited);
        if (argc == 2 && !strcmp(argv[1], "--authority")) {
            exerciseAuthority(app);
            return 0;
        }
        NSString *folder = argc == 2 ? @(argv[1]) : nil;
        for (NSString *action in @[@"init", @"public-key", @"approve-wasm", @"activate-wasm"]) {
            BOOL create = [action isEqual:@"init"];
            BOOL signing = !create && ![action isEqual:@"public-key"];
            char *request[] = {"test", (char *)action.UTF8String, "/Users/demo/.bunker-owner/owner.vault",
                (char *)owner.UTF8String, (char *)release.UTF8String, (char *)component.UTF8String, "00", NULL};
            OwnerPanel *panel = [[OwnerPanel alloc] initWithRequest:request];
            checkLayout(panel, request, signing);
            if (signing) {
                snapshot(panel, folder, [action stringByAppendingString:@"-review.png"]);
                advance(app, panel);
                checkLayout(panel, request, NO);
            }
            snapshot(panel, folder, [action stringByAppendingPathExtension:@"png"]);
            if (create || signing) {
                [panel showInvalidPhrase];
                snapshot(panel, folder, create ? @"mismatch.png" : @"invalid.png");
            }
            for (Decision choice = Approve; choice <= Abort; ++choice) {
                app.decision = choice;
                app.attempts = 0;
                unsigned char buffer[PhraseLimit + 1] = {0};
                size_t n = prompt(request, buffer);
                assert(n == (choice == Approve || choice == Retry ? 16 : 0));
                assert(app.attempts == (choice == Retry ? 2 : 1));
                memset_s(buffer, sizeof buffer, 0, sizeof buffer);
                if (signing && !n) {
                    app.cancelDuringReview = YES;
                    app.attempts = 0;
                    assert(!prompt(request, buffer) && app.attempts == 1);
                    app.cancelDuringReview = NO;
                }
            }
            NSString *longName = [@"/" stringByPaddingToLength:990 withString:@"owner/" startingAtIndex:0];
            request[2] = (char *)[longName stringByAppendingString:@"owner.vault"].UTF8String;
            OwnerPanel *longPath = [[OwnerPanel alloc] initWithRequest:request];
            checkLayout(longPath, request, signing);
            assert(NSHeight(longPath.frame) < 580);
            if (signing) snapshot(longPath, folder, @"long-path.png");
        }
        puts("PASS four offscreen decisions, full fingerprint review, Sign, Cancel, Return, Escape, close, abort, retry and long paths");
    }
    return 0;
}
