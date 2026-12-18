#import "owner-panel.h"
#import <mach-o/getsect.h>
#import <mach-o/ldsyms.h>

// The app uses the dark palette in packages/ui/src/theme.css. The signer
// draws its own controls and needs no app, web content or theme file.
static NSColor *color(unsigned rgb) {
    return [NSColor colorWithSRGBRed:(rgb >> 16) / 255.0 green:((rgb >> 8) & 255) / 255.0
                                blue:(rgb & 255) / 255.0 alpha:1];
}
static NSColor *ink(void) { return color(0xeef3f9); }
static NSColor *soft(void) { return color(0xa7b4c6); }
static NSColor *outlineColor(void) { return [color(0xb2caeb) colorWithAlphaComponent:0.28]; }

static void rounded(NSRect rect, CGFloat radius, NSColor *fill, NSColor *edge, CGFloat width) {
    NSBezierPath *path = [NSBezierPath bezierPathWithRoundedRect:NSInsetRect(rect, width/2, width/2)
                                                        xRadius:radius yRadius:radius];
    if (fill) { [fill setFill]; [path fill]; }
    if (edge) { [edge setStroke]; path.lineWidth = width; [path stroke]; }
}

@interface OwnerSheet : NSView
@end
@implementation OwnerSheet
- (BOOL)isFlipped { return YES; }
- (NSView *)hitTest:(NSPoint)point {
    // The full 32-point well is clickable, including its padding.
    NSPoint local = [self convertPoint:point fromView:self.superview];
    for (NSView *view in self.subviews) {
        if ([view isKindOfClass:NSSecureTextField.class] &&
            NSPointInRect(local, NSInsetRect(view.frame, -10, -7))) return view;
    }
    return [super hitTest:point];
}
- (void)drawRect:(NSRect)dirty {
    rounded(self.bounds, 12, color(0x090b10), outlineColor(), 1);
    for (NSView *view in self.subviews) {
        NSRect rect = view.frame;
        if ([view isKindOfClass:NSSecureTextField.class]) {
            rect = NSInsetRect(rect, -10, -7);
            rounded(rect, 7, color(0x050608), color(0x6b7a90), 1);
            if (![(NSSecureTextField *)view currentEditor]) continue;
        } else if (![view isKindOfClass:NSButton.class] || self.window.firstResponder != view) {
            continue;
        }
        rounded(NSInsetRect(rect, -4, -4), 11, nil, ink(), 2);
    }
}
@end

// Keep NSButton's keyboard, accessibility and target/action behavior.
@interface OwnerButton : NSButton
@property(nonatomic) BOOL primary;
@property(nonatomic) BOOL hovered;
@end
@implementation OwnerButton
- (void)mouseEntered:(NSEvent *)event { self.hovered = YES; self.needsDisplay = YES; }
- (void)mouseExited:(NSEvent *)event { self.hovered = NO; self.needsDisplay = YES; }
- (void)drawRect:(NSRect)dirty {
    BOOL active = self.hovered || self.highlighted;
    NSColor *face = self.primary ? color(active ? 0xed2028 : 0xe01e26) : color(0x050608);
    rounded(self.bounds, 7, face, self.primary ? nil : (active ? soft() : outlineColor()), 1);
    NSDictionary *style = @{NSFontAttributeName: self.font,
        NSForegroundColorAttributeName: self.primary ? NSColor.whiteColor : ink()};
    NSSize size = [self.title sizeWithAttributes:style];
    [self.title drawAtPoint:NSMakePoint(round((NSWidth(self.bounds)-size.width)/2),
                                        round((NSHeight(self.bounds)-size.height)/2))
             withAttributes:style];
}
@end

static NSTextField *label(NSView *parent, NSString *text, NSRect frame, NSFont *font, NSColor *tint) {
    NSTextField *view = [NSTextField wrappingLabelWithString:text];
    view.font = font;
    view.textColor = tint;
    view.frame = frame;
    [parent addSubview:view];
    return view;
}

static NSFont *bodyFont(void) { return [NSFont systemFontOfSize:13]; }
static NSFont *medium(void) { return [NSFont systemFontOfSize:13 weight:NSFontWeightMedium]; }
static NSFont *mono(void) { return [NSFont monospacedSystemFontOfSize:12 weight:NSFontWeightRegular]; }

static NSSecureTextField *passphrase(NSView *sheet, NSString *title, CGFloat y, CGFloat width) {
    label(sheet, title, NSMakeRect(26, y, width, 18), medium(), ink());
    NSSecureTextField *field = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(36, y+31, width-20, 18)];
    field.bordered = NO;
    field.drawsBackground = NO;
    field.textColor = ink();
    field.font = bodyFont();
    field.focusRingType = NSFocusRingTypeNone;
    field.accessibilityLabel = title;
    field.accessibilityHelp = @"Use 16–1,024 UTF-8 bytes.";
    [sheet addSubview:field];
    return field;
}

@implementation OwnerPanel {
    NSTextField *_hint;
    OwnerButton *_confirm;
}

- (BOOL)canBecomeKeyWindow { return YES; }
- (BOOL)makeFirstResponder:(NSResponder *)responder {
    BOOL changed = [super makeFirstResponder:responder];
    self.contentView.needsDisplay = YES;
    return changed;
}

- (OwnerButton *)button:(NSString *)title right:(CGFloat)x top:(CGFloat)y primary:(BOOL)primary {
    OwnerButton *button = [[OwnerButton alloc] init];
    button.title = title;
    button.primary = primary;
    button.font = primary ? [NSFont systemFontOfSize:13 weight:NSFontWeightSemibold] : medium();
    button.bordered = NO;
    button.focusRingType = NSFocusRingTypeNone;
    button.target = self;
    button.action = @selector(decide:);
    CGFloat width = ceil([title sizeWithAttributes:@{NSFontAttributeName:button.font}].width) + 24;
    button.frame = NSMakeRect(x-width, y, width, 30);
    [button addTrackingArea:[[NSTrackingArea alloc] initWithRect:NSZeroRect
        options:NSTrackingMouseEnteredAndExited | NSTrackingActiveInKeyWindow | NSTrackingInVisibleRect
        owner:button userInfo:nil]];
    [self.contentView addSubview:button];
    return button;
}

- (void)decide:(id)sender {
    if (NSApp.modalWindow == self)
        [NSApp stopModalWithCode:sender == _confirm ? NSModalResponseOK : NSModalResponseCancel];
}

- (void)cancelOperation:(id)sender { [self decide:nil]; }
- (void)performClose:(id)sender { [self decide:nil]; }
- (BOOL)performKeyEquivalent:(NSEvent *)event {
    // Return never approves. Space on a deliberately focused button still works.
    if (event.keyCode == 53 || event.keyCode == 36 || event.keyCode == 76 ||
        ((event.modifierFlags & NSEventModifierFlagCommand) && [event.charactersIgnoringModifiers isEqual:@"w"])) {
        [self decide:nil];
        return YES;
    }
    return [super performKeyEquivalent:event];
}

- (instancetype)initWithRequest:(char **)argv {
    BOOL create = !strcmp(argv[1], "init");
    BOOL unlock = !strcmp(argv[1], "public-key");
    BOOL release = !strcmp(argv[1], "approve-wasm");
    BOOL signing = !create && !unlock;
    NSString *action = create ? @"Create vault" : unlock ? @"Read public key" :
                       release ? @"Sign release" : @"Sign activation";
    NSString *heading = create ? @"Create your owner vault" : @"Unlock your owner key";
    NSString *detail = create ? @"Choose a passphrase you can keep safe. There’s no reset." :
                       unlock ? @"Read your public key to identify this vault. Nothing will be signed." :
                       release ? @"Prepare the clones for this release. Going live takes a separate approval." :
                       @"Let the clones answer public requests until this release expires.";

    // Widen signing decisions just enough for every fingerprint on one line.
    CGFloat width = signing ? ceil([@(argv[3]) sizeWithAttributes:@{NSFontAttributeName:mono()}].width)+8 : 368;
    CGFloat right = 26 + width;
    self = [super initWithContentRect:NSMakeRect(0, 0, right+26, 520) styleMask:NSWindowStyleMaskBorderless
                             backing:NSBackingStoreBuffered defer:YES];
    if (!self) return nil;
    self.appearance = [NSAppearance appearanceNamed:NSAppearanceNameDarkAqua];
    self.title = [@"Bunker Owner • " stringByAppendingString:action];
    self.restorable = NO;
    self.releasedWhenClosed = NO;
    self.hidesOnDeactivate = NO;
    self.movableByWindowBackground = YES;
    self.opaque = NO;
    self.hasShadow = YES;
    self.backgroundColor = NSColor.clearColor;
    self.animationBehavior = NSWindowAnimationBehaviorNone;
    OwnerSheet *sheet = [[OwnerSheet alloc] initWithFrame:self.contentView.bounds];
    self.contentView = sheet;

    unsigned long count = 0;
    const uint8_t *mark = getsectiondata(&_mh_execute_header, "__TEXT", "__owner_mark", &count);
    if (!mark || !count) return nil;
    NSImage *head = [[NSImage alloc] initWithData:[NSData dataWithBytes:mark length:count]];
    if (!head) return nil;
    NSImageView *icon = [[NSImageView alloc] initWithFrame:NSMakeRect(26, 26, 58, 42)];
    icon.image = head;
    icon.imageScaling = NSImageScaleProportionallyUpOrDown;
    icon.accessibilityElement = NO;
    [sheet addSubview:icon];
    label(sheet, heading, NSMakeRect(100, 26, width-74, 23),
          [NSFont systemFontOfSize:17 weight:NSFontWeightSemibold], ink());
    NSTextField *description = label(sheet, detail, NSMakeRect(100, 52, width-74, 50), bodyFont(), soft());
    CGFloat y = 52 + ceil([description.cell cellSizeForBounds:description.bounds].height) + 20;

    NSTextField *vaultLabel = label(sheet, @"Vault", NSMakeRect(26, y, width, 18), medium(), ink());
    y += 22;
    // Keep every path byte available without pushing the controls offscreen.
    NSTextField *path = label(sheet, @(argv[2]), NSMakeRect(26, y, width, 18), mono(), soft());
    path.selectable = YES;
    path.lineBreakMode = NSLineBreakByCharWrapping;
    CGFloat height = ceil([path.cell cellSizeForBounds:NSMakeRect(0, 0, width, CGFLOAT_MAX)].height);
    path.frame = NSMakeRect(26, y, width, height);
    if (height > 48) {
        vaultLabel.stringValue = @"Vault · Scroll to review the full path";
        NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(26, y, width, 48)];
        scroll.drawsBackground = NO;
        scroll.hasVerticalScroller = YES;
        scroll.autohidesScrollers = YES;
        CGFloat available = scroll.contentSize.width;
        height = ceil([path.cell cellSizeForBounds:NSMakeRect(0, 0, available, CGFLOAT_MAX)].height);
        path.frame = NSMakeRect(0, 0, available, height);
        scroll.documentView = path;
        [sheet addSubview:scroll];
        height = 48;
    }
    y += height + 18;
    if (signing) {
        NSArray *labels = @[@"Owner public key", @"Release SHA-256",
                            release ? @"Component SHA-256" : @"Activation SHA-256"];
        for (int i = 0; i < 3; ++i) {
            label(sheet, labels[i], NSMakeRect(26, y, width, 18), medium(), ink());
            NSTextField *pin = label(sheet, @(argv[i+3]), NSMakeRect(26, y+22, width, 18), mono(), soft());
            pin.selectable = YES;
            y += 54;
        }
    }

    _phrase = passphrase(sheet, create ? @"New passphrase" : @"Owner passphrase", y, width);
    if (create) {
        y += 70;
        _repeat = passphrase(sheet, @"Repeat your passphrase", y, width);
    }
    _hint = label(sheet, @"Use 16–1,024 UTF-8 bytes.", NSMakeRect(26, y+64, width, 20),
                  [NSFont systemFontOfSize:12], soft());
    y += 102;
    label(sheet, @"Bunker Owner", NSMakeRect(26, y+7, 120, 18), medium(), soft());
    _confirm = [self button:action right:right top:y primary:YES];
    NSButton *cancel = [self button:@"Cancel" right:NSMinX(_confirm.frame)-10 top:y primary:NO];
    cancel.keyEquivalent = @"\r";
    self.defaultButtonCell = cancel.cell;
    self.initialFirstResponder = _phrase;
    [self setContentSize:NSMakeSize(right+26, y+56)];
    [self center];
    return self;
}

- (void)showInvalidPhrase {
    _hint.stringValue = _repeat ? @"⚠  Match both entries. Use 16–1,024 UTF-8 bytes." :
                                  @"⚠  Use a passphrase of 16–1,024 UTF-8 bytes.";
    _hint.textColor = color(0xffbe6f);
    if (self.isVisible) {
        NSAccessibilityPostNotificationWithUserInfo(self, NSAccessibilityAnnouncementRequestedNotification,
            @{NSAccessibilityAnnouncementKey:_hint.stringValue, NSAccessibilityPriorityKey:@(NSAccessibilityPriorityHigh)});
    }
    [self makeFirstResponder:_phrase];
}
@end
