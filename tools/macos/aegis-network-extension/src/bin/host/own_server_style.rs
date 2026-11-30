//! Look of the own-server window: input wells, button plates and the frame
//! layout of each phase. Behaviour, secrets handling and phase rules stay in
//! `own_server_window.rs`; this file only draws.

use super::*;

/// Colours of the dark AEGIS surface.
pub(super) const BACKGROUND: u32 = 0x000B_1220;
const WELL: u32 = 0x0011_1A2E;
const WELL_BORDER: u32 = 0x002E_3D5C;
const TEXT: u32 = 0x00E6_EDF7;
const MUTED: u32 = 0x0094_A3B8;
const PLACEHOLDER: u32 = 0x0064_748B;
const ACCENT: u32 = 0x0025_63EB;
const SECONDARY: u32 = 0x001B_2740;
const DANGER_FILL: u32 = 0x002A_1620;
const DANGER_BORDER: u32 = 0x007F_1D1D;
const DANGER_TEXT: u32 = 0x00FC_A5A5;

const MARGIN: f64 = 24.0;
const ENTRY: f64 = 40.0;
const BUTTON: f64 = 44.0;
const SEGMENT: f64 = 36.0;
const PORT_WIDTH: f64 = 112.0;
const GAP: f64 = 12.0;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Primary,
    Secondary,
    Danger,
    Segment,
    Check,
}

/// What the user sees of one button: a rounded plate and a centred title.
/// The `NSButton` itself is transparent and lies on top, so it still takes
/// the click and keyboard focus.
pub(super) struct Face {
    plate: Retained<AnyObject>,
    label: Retained<NSTextField>,
    kind: Kind,
}

/// Rounded wells behind the entry fields, in `Fields` order: host, port,
/// user, password, key, passphrase.
pub(super) struct Wells(Vec<Retained<AnyObject>>);

fn rect(x: f64, top: f64, width: f64, height: f64) -> NSRect {
    NSRect {
        origin: NSPoint {
            x,
            y: HEIGHT - top - height,
        },
        size: NSSize { width, height },
    }
}

fn full(top: f64, height: f64) -> NSRect {
    rect(MARGIN, top, WIDTH - 2.0 * MARGIN, height)
}

fn plate(content: &NSView, below: &AnyObject) -> Retained<AnyObject> {
    // NSBox of the custom type draws fill, border and corners itself.
    let view: Retained<AnyObject> = unsafe { msg_send![objc2::class!(NSBox), new] };
    unsafe {
        let _: () = msg_send![&*view, setBoxType: 4usize];
        let _: () = msg_send![&*view, setTitlePosition: 0usize];
        let _: () = msg_send![content, addSubview: &*view, positioned: -1isize, relativeTo: below];
    }
    view
}

fn paint(mtm: MainThreadMarker, view: &AnyObject, fill: u32, border: Option<u32>, radius: f64) {
    unsafe {
        let _: () = msg_send![view, setFillColor: &*color(mtm, fill)];
        let _: () = msg_send![view, setCornerRadius: radius];
        match border {
            Some(hex) => {
                let _: () = msg_send![view, setBorderColor: &*color(mtm, hex)];
                let _: () = msg_send![view, setBorderWidth: 1.0f64];
            }
            None => {
                let _: () = msg_send![view, setBorderWidth: 0.0f64];
            }
        }
    }
}

/// A plain text field drawn inside a rounded well.
pub(super) fn style_entry(mtm: MainThreadMarker, item: &NSTextField) {
    item.setEditable(true);
    item.setBezeled(false);
    item.setDrawsBackground(false);
    item.setTextColor(Some(&color(mtm, TEXT)));
    item.setFont(Some(&NSFont::systemFontOfSize(mtm, 15.0)));
    unsafe {
        let _: () = msg_send![item, setFocusRingType: 1isize];
    }
}

/// Same look for the secure fields; the hardening stays with the caller.
pub(super) fn style_secret(mtm: MainThreadMarker, item: &NSSecureTextField) {
    item.setEditable(true);
    item.setFont(Some(&NSFont::systemFontOfSize(mtm, 15.0)));
    item.setTextColor(Some(&color(mtm, TEXT)));
    unsafe {
        let _: () = msg_send![item, setBezeled: false];
        let _: () = msg_send![item, setDrawsBackground: false];
        let _: () = msg_send![item, setFocusRingType: 1isize];
    }
}

/// Placeholder in a colour that is readable on the dark well.
pub(super) fn placeholder(mtm: MainThreadMarker, item: &AnyObject, text: &str) {
    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {
        static NSForegroundColorAttributeName: *const AnyObject;
        static NSFontAttributeName: *const AnyObject;
    }
    unsafe {
        let shade = color(mtm, PLACEHOLDER);
        let font = NSFont::systemFontOfSize(mtm, 15.0);
        let keys = [NSForegroundColorAttributeName, NSFontAttributeName];
        let values: [*const AnyObject; 2] = [
            (&*shade as *const NSColor).cast(),
            (&*font as *const NSFont).cast(),
        ];
        let attributes: *mut AnyObject = msg_send![
            objc2::class!(NSDictionary),
            dictionaryWithObjects: values.as_ptr(),
            forKeys: keys.as_ptr(),
            count: 2usize
        ];
        let string: *mut AnyObject = msg_send![objc2::class!(NSAttributedString), alloc];
        let string: *mut AnyObject =
            msg_send![string, initWithString: &*ns(text), attributes: attributes];
        if !string.is_null() {
            let _: () = msg_send![item, setPlaceholderAttributedString: string];
            let _: () = msg_send![string, release];
        }
    }
}

pub(super) fn wells(mtm: MainThreadMarker, content: &NSView, entries: [&AnyObject; 6]) -> Wells {
    Wells(
        entries
            .into_iter()
            .map(|entry| {
                let well = plate(content, entry);
                paint(mtm, &well, WELL, Some(WELL_BORDER), 10.0);
                well
            })
            .collect(),
    )
}

pub(super) fn style_button(mtm: MainThreadMarker, item: &NSButton) {
    item.setFont(Some(&NSFont::systemFontOfSize(mtm, 15.0)));
    unsafe {
        let _: () = msg_send![item, setBordered: false];
        let _: () = msg_send![item, setTransparent: true];
    }
}

pub(super) fn face(mtm: MainThreadMarker, content: &NSView, button: &NSButton, kind: Kind) -> Face {
    let plate = plate(content, button);
    let label = NSTextField::labelWithString(mtm, &ns(""));
    label.setDrawsBackground(false);
    label.setBezeled(false);
    unsafe {
        let alignment = if kind == Kind::Check { 0isize } else { 1isize };
        let _: () = msg_send![&label, setAlignment: alignment];
        let _: () =
            msg_send![content, addSubview: &*label, positioned: -1isize, relativeTo: button];
    }
    Face { plate, label, kind }
}

fn paint_face(mtm: MainThreadMarker, face: &Face, selected: bool) {
    let (fill, border, text, bold) = match face.kind {
        Kind::Primary => (Some(ACCENT), None, 0x00FF_FFFF, true),
        Kind::Secondary => (Some(SECONDARY), Some(WELL_BORDER), TEXT, false),
        Kind::Danger => (Some(DANGER_FILL), Some(DANGER_BORDER), DANGER_TEXT, false),
        Kind::Segment if selected => (Some(ACCENT), None, 0x00FF_FFFF, true),
        Kind::Segment => (Some(WELL), Some(WELL_BORDER), MUTED, false),
        Kind::Check => (None, None, TEXT, false),
    };
    match fill {
        Some(fill) => paint(mtm, &face.plate, fill, border, 10.0),
        None => hide(&face.plate, true),
    }
    face.label.setTextColor(Some(&color(mtm, text)));
    let font = if bold {
        NSFont::boldSystemFontOfSize(mtm, 15.0)
    } else {
        NSFont::systemFontOfSize(mtm, 15.0)
    };
    face.label.setFont(Some(&font));
}

fn put_entry(well: &AnyObject, entry: &AnyObject, frame: NSRect, multiline: bool) {
    place(well, frame);
    let inner = if multiline {
        NSRect {
            origin: NSPoint {
                x: frame.origin.x + 12.0,
                y: frame.origin.y + 8.0,
            },
            size: NSSize {
                width: frame.size.width - 24.0,
                height: frame.size.height - 16.0,
            },
        }
    } else {
        NSRect {
            origin: NSPoint {
                x: frame.origin.x + 12.0,
                y: frame.origin.y + (frame.size.height - 22.0) / 2.0,
            },
            size: NSSize {
                width: frame.size.width - 24.0,
                height: 22.0,
            },
        }
    };
    place(entry, inner);
}

/// `carriers`: the install form shows «Только TCP» above its button.
pub(super) fn layout_frames(
    mtm: MainThreadMarker,
    fields: &Fields,
    password: bool,
    carriers: bool,
) {
    let main = WIDTH - 2.0 * MARGIN - GAP - PORT_WIDTH;
    let port_x = MARGIN + main + GAP;
    place(&fields.heading, full(22.0, 28.0));
    place(&fields.subheading, full(54.0, 36.0));
    if fields.form_labels.len() >= 4 {
        place(&fields.form_labels[0], rect(MARGIN, 104.0, main, 18.0));
        place(
            &fields.form_labels[1],
            rect(port_x, 104.0, PORT_WIDTH, 18.0),
        );
        place(&fields.form_labels[2], full(180.0, 18.0));
        place(&fields.form_labels[3], full(256.0, 18.0));
    }
    let entries: [(&AnyObject, NSRect, bool); 6] = [
        (&fields.host, rect(MARGIN, 124.0, main, ENTRY), false),
        (&fields.port, rect(port_x, 124.0, PORT_WIDTH, ENTRY), false),
        (&fields.user, full(200.0, ENTRY), false),
        (&fields.password, full(324.0, ENTRY), false),
        (&fields.key, full(324.0, 120.0), true),
        (&fields.passphrase, full(508.0, ENTRY), false),
    ];
    for ((entry, frame, multiline), well) in entries.into_iter().zip(&fields.wells.0) {
        let hidden: bool = unsafe { msg_send![entry, isHidden] };
        hide(well, hidden);
        put_entry(well, entry, frame, multiline);
    }
    let half = (WIDTH - 2.0 * MARGIN - 8.0) / 2.0;
    place(&fields.password_button, rect(MARGIN, 276.0, half, SEGMENT));
    place(
        &fields.key_button,
        rect(MARGIN + half + 8.0, 276.0, half, SEGMENT),
    );
    place(&fields.key_file, full(456.0, SEGMENT));
    let below = if password { 384.0 } else { 568.0 };
    place(&fields.tcp_only, full(below, 28.0));
    let install_top = if carriers { below + 44.0 } else { below };
    place(&fields.install, full(install_top, BUTTON));
    place(&fields.server, full(24.0, 22.0));
    place(&fields.update, full(60.0, BUTTON));
    place(&fields.invite, full(114.0, BUTTON));
    place(&fields.devices, full(168.0, BUTTON));
    place(&fields.remove, full(240.0, BUTTON));
    place(&fields.fingerprint, full(48.0, 72.0));
    place(&fields.accept, full(140.0, BUTTON));
    place(&fields.reject, full(194.0, BUTTON));
    place(&fields.stage, full(48.0, 88.0));
    place(&fields.status, full(HEIGHT - 64.0, 36.0));
    let buttons: [&NSButton; 11] = [
        &fields.password_button,
        &fields.key_button,
        &fields.key_file,
        &fields.install,
        &fields.accept,
        &fields.reject,
        &fields.update,
        &fields.invite,
        &fields.remove,
        &fields.devices,
        &fields.tcp_only,
    ];
    for (index, (face, button)) in fields.faces.iter().zip(buttons).enumerate() {
        let selected = match index {
            0 => password,
            1 => !password,
            _ => false,
        };
        paint_face(mtm, face, selected);
        let hidden: bool = unsafe { msg_send![button, isHidden] };
        hide(&face.plate, hidden || face.kind == Kind::Check);
        hide(&face.label, hidden);
        let frame: NSRect = unsafe { msg_send![button, frame] };
        place(&face.plate, frame);
        let inset = if face.kind == Kind::Check { 4.0 } else { 8.0 };
        place(
            &face.label,
            NSRect {
                origin: NSPoint {
                    x: frame.origin.x + inset,
                    y: frame.origin.y + (frame.size.height - 20.0) / 2.0,
                },
                size: NSSize {
                    width: frame.size.width - 2.0 * inset,
                    height: 20.0,
                },
            },
        );
        let title: Retained<NSString> = unsafe { msg_send![button, title] };
        face.label.setStringValue(&title);
    }
}
