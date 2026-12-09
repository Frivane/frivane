//! v39 menu-bar app: the few AppKit classes and methods it uses, declared
//! with objc2's own `extern_class!`/`extern_methods!` (the macros
//! `objc2-app-kit` is generated with), so no crate is added and
//! `Cargo.lock` is unchanged. Classes resolve at run time
//! (`objc_getClass`); `menu_app::run` loads AppKit first, so CLI verbs never
//! load it. Every method here is called on the main thread only.
// The Rust names are AppKit's selectors, as in `objc2-app-kit`.
#![allow(non_snake_case)]

use objc2::rc::{Allocated, Retained};
use objc2::runtime::{AnyObject, NSObject, Sel};
use objc2::{extern_class, extern_methods, MainThreadMarker, MainThreadOnly};
use objc2_foundation::{NSArray, NSData, NSRect, NSSize, NSString, NSURL};

pub type CGFloat = f64;

/// `NSVariableStatusItemLength`.
pub const VARIABLE_STATUS_ITEM_LENGTH: CGFloat = -1.0;
/// `NSApplicationActivationPolicyAccessory`: no Dock icon, no app menu.
pub const ACTIVATION_POLICY_ACCESSORY: isize = 1;
/// `NSAlertFirstButtonReturn`; later buttons count up from it.
pub const ALERT_FIRST_BUTTON: isize = 1000;
/// `NSModalResponseOK`.
pub const MODAL_RESPONSE_OK: isize = 1;
/// `NSAlertStyleWarning`, `NSAlertStyleInformational`.
pub const ALERT_STYLE_WARNING: usize = 0;
pub const ALERT_STYLE_INFORMATIONAL: usize = 1;
/// `NSImageOnly`.
pub const IMAGE_ONLY: usize = 1;
/// `NSPasteboardTypeString`'s value.
pub const PASTEBOARD_TYPE_STRING: &str = "public.utf8-plain-text";

extern_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSResponder"]
    pub struct NSResponder;
);

extern_class!(
    #[unsafe(super(NSResponder, NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSApplication"]
    pub struct NSApplication;
);

impl NSApplication {
    extern_methods!(
        #[unsafe(method(sharedApplication))]
        pub fn sharedApplication(mtm: MainThreadMarker) -> Retained<NSApplication>;

        #[unsafe(method(setActivationPolicy:))]
        pub fn setActivationPolicy(&self, policy: isize) -> bool;

        #[unsafe(method(activate))]
        pub fn activate(&self);

        #[unsafe(method(run))]
        pub fn run(&self);

        #[unsafe(method(terminate:))]
        pub fn terminate(&self, sender: Option<&AnyObject>);
    );
}

extern_class!(
    #[unsafe(super(NSResponder, NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSView"]
    pub struct NSView;
);

impl NSView {
    extern_methods!(
        #[unsafe(method(initWithFrame:))]
        pub fn initWithFrame(this: Allocated<Self>, frame: NSRect) -> Retained<Self>;

        #[unsafe(method(addSubview:))]
        pub fn addSubview(&self, view: &AnyObject);

        #[unsafe(method(setToolTip:))]
        pub fn setToolTip(&self, tip: Option<&NSString>);

        #[unsafe(method(setHidden:))]
        pub fn setHidden(&self, hidden: bool);
    );
}

extern_class!(
    #[unsafe(super(NSView, NSResponder, NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSControl"]
    pub struct NSControl;
);

extern_class!(
    #[unsafe(super(NSControl, NSView, NSResponder, NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSButton"]
    pub struct NSButton;
);

impl NSButton {
    extern_methods!(
        #[unsafe(method(buttonWithTitle:target:action:))]
        pub fn buttonWithTitle_target_action(
            mtm: MainThreadMarker,
            title: &NSString,
            target: Option<&AnyObject>,
            action: Option<Sel>,
        ) -> Retained<Self>;

        #[unsafe(method(setTitle:))]
        pub fn setTitle(&self, title: &NSString);

        #[unsafe(method(setFont:))]
        pub fn setFont(&self, font: Option<&NSFont>);

        #[unsafe(method(setImage:))]
        pub fn setImage(&self, image: Option<&NSImage>);

        #[unsafe(method(setImagePosition:))]
        pub fn setImagePosition(&self, position: usize);

        #[unsafe(method(setButtonType:))]
        pub fn setButtonType(&self, kind: isize);

        #[unsafe(method(setState:))]
        pub fn setState(&self, state: isize);

        #[unsafe(method(state))]
        pub fn state(&self) -> isize;
    );
}

extern_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSImage"]
    pub struct NSImage;
);

impl NSImage {
    extern_methods!(
        #[unsafe(method(initWithData:))]
        pub fn initWithData(this: Allocated<Self>, data: &NSData) -> Option<Retained<Self>>;

        #[unsafe(method(setSize:))]
        pub fn setSize(&self, size: NSSize);

        #[unsafe(method(setAccessibilityDescription:))]
        pub fn setAccessibilityDescription(&self, description: Option<&NSString>);

        #[unsafe(method(setTemplate:))]
        pub fn setTemplate(&self, template: bool);
    );
}

extern_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSStatusBar"]
    pub struct NSStatusBar;
);

impl NSStatusBar {
    extern_methods!(
        #[unsafe(method(systemStatusBar))]
        pub fn systemStatusBar(mtm: MainThreadMarker) -> Retained<NSStatusBar>;

        #[unsafe(method(statusItemWithLength:))]
        pub fn statusItemWithLength(&self, length: CGFloat) -> Retained<NSStatusItem>;
    );
}

extern_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSStatusItem"]
    pub struct NSStatusItem;
);

impl NSStatusItem {
    extern_methods!(
        /// The status item's `NSStatusBarButton` (an `NSButton`).
        #[unsafe(method(button))]
        pub fn button(&self) -> Option<Retained<NSButton>>;

        #[unsafe(method(setMenu:))]
        pub fn setMenu(&self, menu: Option<&NSMenu>);
    );
}

extern_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSMenu"]
    pub struct NSMenu;
);

impl NSMenu {
    extern_methods!(
        #[unsafe(method(initWithTitle:))]
        pub fn initWithTitle(this: Allocated<Self>, title: &NSString) -> Retained<Self>;

        #[unsafe(method(addItem:))]
        pub fn addItem(&self, item: &NSMenuItem);

        #[unsafe(method(removeAllItems))]
        pub fn removeAllItems(&self);

        #[unsafe(method(setAutoenablesItems:))]
        pub fn setAutoenablesItems(&self, flag: bool);

        /// The delegate (`menuWillOpen:`) is held weakly by AppKit.
        #[unsafe(method(setDelegate:))]
        pub fn setDelegate(&self, delegate: Option<&AnyObject>);
    );
}

extern_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSMenuItem"]
    pub struct NSMenuItem;
);

impl NSMenuItem {
    extern_methods!(
        #[unsafe(method(initWithTitle:action:keyEquivalent:))]
        pub fn initWithTitle_action_keyEquivalent(
            this: Allocated<Self>,
            title: &NSString,
            action: Option<Sel>,
            key_equivalent: &NSString,
        ) -> Retained<Self>;

        #[unsafe(method(separatorItem))]
        pub fn separatorItem(mtm: MainThreadMarker) -> Retained<NSMenuItem>;

        /// The target is held weakly by AppKit.
        #[unsafe(method(setTarget:))]
        pub fn setTarget(&self, target: Option<&AnyObject>);

        #[unsafe(method(setEnabled:))]
        pub fn setEnabled(&self, enabled: bool);

        #[unsafe(method(setState:))]
        pub fn setState(&self, state: isize);

        #[unsafe(method(setToolTip:))]
        pub fn setToolTip(&self, tip: Option<&NSString>);

        /// v45: the More submenu.
        #[unsafe(method(setSubmenu:))]
        pub fn setSubmenu(&self, submenu: Option<&NSMenu>);
    );
}

extern_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSAlert"]
    pub struct NSAlert;
);

impl NSAlert {
    extern_methods!(
        #[unsafe(method(new))]
        pub fn new(mtm: MainThreadMarker) -> Retained<NSAlert>;

        #[unsafe(method(setMessageText:))]
        pub fn setMessageText(&self, text: &NSString);

        #[unsafe(method(setInformativeText:))]
        pub fn setInformativeText(&self, text: &NSString);

        #[unsafe(method(setAlertStyle:))]
        pub fn setAlertStyle(&self, style: usize);

        #[unsafe(method(addButtonWithTitle:))]
        pub fn addButtonWithTitle(&self, title: &NSString) -> Retained<NSButton>;

        #[unsafe(method(runModal))]
        pub fn runModal(&self) -> isize;
    );
}

extern_class!(
    #[unsafe(super(NSResponder, NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSWindow"]
    pub struct NSWindow;
);

extern_class!(
    #[unsafe(super(NSWindow, NSResponder, NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSPanel"]
    pub struct NSPanel;
);

extern_class!(
    #[unsafe(super(NSPanel, NSWindow, NSResponder, NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSSavePanel"]
    pub struct NSSavePanel;
);

impl NSSavePanel {
    extern_methods!(
        #[unsafe(method(setMessage:))]
        pub fn setMessage(&self, message: Option<&NSString>);

        #[unsafe(method(setPrompt:))]
        pub fn setPrompt(&self, prompt: Option<&NSString>);

        #[unsafe(method(setCanCreateDirectories:))]
        pub fn setCanCreateDirectories(&self, flag: bool);

        /// v45: the invitation file filter (`aegis-invite`). Deprecated
        /// since macOS 12 in favour of content types, still honoured; the
        /// host checks the extension again.
        #[unsafe(method(setAllowedFileTypes:))]
        pub fn setAllowedFileTypes(&self, types: Option<&NSArray<NSString>>);

        #[unsafe(method(runModal))]
        pub fn runModal(&self) -> isize;

        #[unsafe(method(URL))]
        pub fn URL(&self) -> Option<Retained<NSURL>>;
    );
}

extern_class!(
    #[unsafe(super(NSSavePanel, NSPanel, NSWindow, NSResponder, NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSOpenPanel"]
    pub struct NSOpenPanel;
);

impl NSOpenPanel {
    extern_methods!(
        #[unsafe(method(openPanel))]
        pub fn openPanel(mtm: MainThreadMarker) -> Retained<NSOpenPanel>;

        #[unsafe(method(setCanChooseFiles:))]
        pub fn setCanChooseFiles(&self, flag: bool);

        #[unsafe(method(setCanChooseDirectories:))]
        pub fn setCanChooseDirectories(&self, flag: bool);

        #[unsafe(method(setAllowsMultipleSelection:))]
        pub fn setAllowsMultipleSelection(&self, flag: bool);
    );
}

extern_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSPasteboard"]
    pub struct NSPasteboard;
);

impl NSPasteboard {
    extern_methods!(
        #[unsafe(method(generalPasteboard))]
        pub fn generalPasteboard(mtm: MainThreadMarker) -> Retained<NSPasteboard>;

        #[unsafe(method(stringForType:))]
        pub fn stringForType(&self, data_type: &NSString) -> Option<Retained<NSString>>;

        #[unsafe(method(clearContents))]
        pub fn clearContents(&self) -> isize;

        #[unsafe(method(setString:forType:))]
        pub fn setString_forType(&self, string: &NSString, data_type: &NSString) -> bool;
    );
}

extern_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSWorkspace"]
    pub struct NSWorkspace;
);

impl NSWorkspace {
    extern_methods!(
        #[unsafe(method(sharedWorkspace))]
        pub fn sharedWorkspace(mtm: MainThreadMarker) -> Retained<NSWorkspace>;

        #[unsafe(method(openURL:))]
        pub fn openURL(&self, url: &NSURL) -> bool;
    );
}

extern_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSColor"]
    pub struct NSColor;
);

impl NSColor {
    extern_methods!(
        #[unsafe(method(colorWithCalibratedRed:green:blue:alpha:))]
        pub fn colorWithCalibratedRed_green_blue_alpha(
            mtm: MainThreadMarker,
            red: CGFloat,
            green: CGFloat,
            blue: CGFloat,
            alpha: CGFloat,
        ) -> Retained<Self>;
    );
}

extern_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSFont"]
    pub struct NSFont;
);

impl NSFont {
    extern_methods!(
        #[unsafe(method(systemFontOfSize:))]
        pub fn systemFontOfSize(mtm: MainThreadMarker, size: CGFloat) -> Retained<Self>;

        #[unsafe(method(boldSystemFontOfSize:))]
        pub fn boldSystemFontOfSize(mtm: MainThreadMarker, size: CGFloat) -> Retained<Self>;

        #[unsafe(method(userFixedPitchFontOfSize:))]
        pub fn userFixedPitchFontOfSize(mtm: MainThreadMarker, size: CGFloat) -> Retained<Self>;
    );
}

extern_class!(
    #[unsafe(super(NSControl, NSView, NSResponder, NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSTextField"]
    pub struct NSTextField;
);

impl NSTextField {
    extern_methods!(
        #[unsafe(method(labelWithString:))]
        pub fn labelWithString(mtm: MainThreadMarker, string: &NSString) -> Retained<Self>;

        #[unsafe(method(initWithFrame:))]
        pub fn initWithFrame(this: Allocated<Self>, frame: NSRect) -> Retained<Self>;

        #[unsafe(method(setStringValue:))]
        pub fn setStringValue(&self, value: &NSString);

        #[unsafe(method(stringValue))]
        pub fn stringValue(&self) -> Retained<NSString>;

        #[unsafe(method(setEditable:))]
        pub fn setEditable(&self, editable: bool);

        #[unsafe(method(setBezeled:))]
        pub fn setBezeled(&self, bezeled: bool);

        #[unsafe(method(setDrawsBackground:))]
        pub fn setDrawsBackground(&self, draws: bool);

        #[unsafe(method(setBackgroundColor:))]
        pub fn setBackgroundColor(&self, color: Option<&NSColor>);

        #[unsafe(method(setTextColor:))]
        pub fn setTextColor(&self, color: Option<&NSColor>);

        #[unsafe(method(setFont:))]
        pub fn setFont(&self, font: Option<&NSFont>);

        #[unsafe(method(setPlaceholderString:))]
        pub fn setPlaceholderString(&self, value: Option<&NSString>);

        #[unsafe(method(setAlignment:))]
        pub fn setAlignment(&self, alignment: isize);
    );
}

extern_class!(
    #[unsafe(super(NSTextField, NSControl, NSView, NSResponder, NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NSSecureTextField"]
    pub struct NSSecureTextField;
);

impl NSSecureTextField {
    extern_methods!(
        #[unsafe(method(initWithFrame:))]
        pub fn initWithFrame(this: Allocated<Self>, frame: NSRect) -> Retained<Self>;

        #[unsafe(method(setStringValue:))]
        pub fn setStringValue(&self, value: &NSString);

        #[unsafe(method(stringValue))]
        pub fn stringValue(&self) -> Retained<NSString>;

        #[unsafe(method(setEditable:))]
        pub fn setEditable(&self, editable: bool);

        #[unsafe(method(setFont:))]
        pub fn setFont(&self, font: Option<&NSFont>);

        #[unsafe(method(setPlaceholderString:))]
        pub fn setPlaceholderString(&self, value: Option<&NSString>);
    );
}

impl NSWindow {
    extern_methods!(
        #[unsafe(method(initWithContentRect:styleMask:backing:defer:))]
        pub fn initWithContentRect_styleMask_backing_defer(
            this: Allocated<Self>,
            content_rect: NSRect,
            style: usize,
            backing: usize,
            flag: bool,
        ) -> Retained<Self>;

        #[unsafe(method(setTitle:))]
        pub fn setTitle(&self, title: &NSString);

        #[unsafe(method(setBackgroundColor:))]
        pub fn setBackgroundColor(&self, color: Option<&NSColor>);

        #[unsafe(method(contentView))]
        pub fn contentView(&self) -> Option<Retained<NSView>>;

        #[unsafe(method(center))]
        pub fn center(&self);

        #[unsafe(method(makeKeyAndOrderFront:))]
        pub fn makeKeyAndOrderFront(&self, sender: Option<&AnyObject>);

        #[unsafe(method(setReleasedWhenClosed:))]
        pub fn setReleasedWhenClosed(&self, released: bool);

        #[unsafe(method(setDelegate:))]
        pub fn setDelegate(&self, delegate: Option<&AnyObject>);
    );
}
