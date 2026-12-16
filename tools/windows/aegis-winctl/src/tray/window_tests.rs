//! The own-server window's plan at every scale and language, its Spanish
//! texts, and the resources linked into aegis-tray.exe.
use super::l10n::{self, Lang};
use super::layout::{self, Contents, Measures, Plan, Rect, Slot};
use super::screen::{Button, Screen, ALL_BUTTONS};

#[path = "../../build/resource.rs"]
mod resource;

const LANGS: [Lang; 3] = [Lang::En, Lang::Ru, Lang::Es];
const SCALES: [i32; 4] = [96, 120, 144, 192];

/// Wider than Segoe UI 9 draws these texts.
fn width(text: &str, dpi: i32) -> i32 {
    layout::scaled(text.chars().count() as i32 * 7, dpi)
}

fn measures(dpi: i32, lines: i32) -> Measures {
    let line = layout::scaled(15, dpi);
    Measures {
        dpi,
        line,
        status: lines * line,
        key_browse: width("Выбрать файл ключа…", dpi),
        auth_password: width("Contraseña", dpi),
        auth_key: width("Clave", dpi),
    }
}

fn sized(buttons: &[Button], dpi: i32) -> Vec<(Button, i32)> {
    buttons
        .iter()
        .map(|button| (*button, width(button.label(), dpi)))
        .collect()
}

fn form(lang: Lang, key_mode: bool, dpi: i32) -> Contents {
    let view = Screen::new(lang, true, false).view();
    let (devices, own): (Vec<Button>, Vec<Button>) =
        view.buttons.iter().partition(|button| button.for_devices());
    Contents {
        form: true,
        key_mode,
        sudo: false,
        fingerprint: false,
        hash: false,
        buttons: sized(&own, dpi),
        device_buttons: sized(&devices, dpi),
    }
}

fn run(buttons: &[Button], dpi: i32) -> Contents {
    Contents {
        form: false,
        key_mode: false,
        sudo: buttons.contains(&Button::Continue),
        fingerprint: buttons.contains(&Button::Accept),
        hash: buttons.contains(&Button::InstallService),
        buttons: sized(buttons, dpi),
        device_buttons: Vec::new(),
    }
}

fn check(plan: &Plan, dpi: i32) {
    let margin = (layout::scaled(layout::CLIENT_WIDTH, dpi) - layout::inner(dpi)) / 2;
    for (slot, rect) in &plan.slots {
        assert!(rect.width > 0 && rect.height > 0, "{slot:?} {rect:?}");
        assert!(rect.x >= margin, "{slot:?} {rect:?}");
        assert!(
            rect.x + rect.width <= margin + layout::inner(dpi) + 1,
            "{slot:?} {rect:?}"
        );
        assert!(rect.y >= margin && rect.y + rect.height <= plan.height - margin + 1);
    }
    for (index, (slot, a)) in plan.slots.iter().enumerate() {
        for (other, b) in &plan.slots[index + 1..] {
            let apart = a.x + a.width <= b.x
                || b.x + b.width <= a.x
                || a.y + a.height <= b.y
                || b.y + b.height <= a.y;
            assert!(apart, "{slot:?} {a:?} over {other:?} {b:?}");
        }
    }
}

#[test]
fn every_step_keeps_its_controls_apart_and_inside_the_margins() {
    for lang in LANGS {
        l10n::with(lang, || {
            for dpi in SCALES {
                for lines in [1, 2, 4] {
                    for key_mode in [false, true] {
                        let contents = form(lang, key_mode, dpi);
                        check(&layout::plan(&contents, measures(dpi, lines)), dpi);
                    }
                    for buttons in [
                        &[][..],
                        &[Button::Accept, Button::Cancel],
                        &[Button::Update, Button::Reuse, Button::Cancel],
                        &[Button::Continue, Button::Cancel],
                        &[Button::InstallService, Button::Close],
                        &[Button::SaveInvitation, Button::Close],
                    ] {
                        check(&layout::plan(&run(buttons, dpi), measures(dpi, lines)), dpi);
                    }
                }
            }
        });
    }
}

#[test]
fn the_divider_has_no_part_that_the_system_leaves_unpainted() {
    for dpi in SCALES {
        let plan = layout::plan(&form(Lang::Ru, true, dpi), measures(dpi, 1));
        assert_eq!(plan.rect(Slot::Divider).unwrap().height, 2, "{dpi}");
    }
}

#[test]
fn the_whole_form_fits_a_common_screen_without_scrolling() {
    // 1920x1080 at 150 percent is 1280x720; the taskbar takes 48 and the
    // title bar 31.
    for lang in LANGS {
        l10n::with(lang, || {
            for dpi in SCALES {
                for key_mode in [false, true] {
                    let plan = layout::plan(&form(lang, key_mode, dpi), measures(dpi, 2));
                    assert!(
                        plan.height <= layout::scaled(720 - 48 - 31, dpi),
                        "{lang:?}"
                    );
                }
            }
        });
    }
}

#[test]
fn only_the_chosen_way_to_sign_in_is_on_the_form() {
    let password = layout::plan(&form(Lang::En, false, 96), measures(96, 2));
    let key = layout::plan(&form(Lang::En, true, 96), measures(96, 2));
    assert!(password.rect(Slot::Password).is_some() && password.rect(Slot::KeyPath).is_none());
    assert!(key.rect(Slot::Passphrase).is_some() && key.rect(Slot::Password).is_none());
    assert!(password.rect(Slot::Stage(0)).is_none());
}

#[test]
fn a_window_never_leaves_the_work_area() {
    let work = (0, 0, 1024, 720);
    assert_eq!(
        layout::within(work, (130, 80, 520, 688)),
        (130, 32, 520, 688)
    );
    assert_eq!(
        layout::within(work, (900, -5, 520, 900)),
        (504, 0, 520, 720)
    );
    // A second monitor to the left.
    let left = (-1280, 0, 0, 984);
    assert_eq!(
        layout::within(left, (-100, 10, 520, 600)),
        (-520, 10, 520, 600)
    );
}

#[test]
fn scrolling_shows_the_focused_control() {
    let button = Rect {
        x: 16,
        y: 560,
        width: 96,
        height: 30,
    };
    let bottom = button.y + button.height;
    let offset = layout::scroll_to(0, 400, 606, button.y, bottom);
    assert!(button.y >= offset && bottom <= offset + 400);
    assert_eq!(layout::scroll_to(offset, 400, 606, 20, 40), 20);
    assert_eq!(layout::scroll_to(50, 700, 606, 20, 40), 0);
}

#[test]
fn naming_and_revoking_need_a_device_id_before_any_question() {
    let mut screen = Screen::new(Lang::En, true, false);
    for action in ["revoke-device", "name-device"] {
        assert!(!screen.device_chosen(action, "", "laptop"));
        assert!(!screen.device_chosen(action, "../etc", "laptop"));
        assert!(screen.device_chosen(action, "fixture-device", "ноутбук-2"));
    }
    assert!(screen.device_chosen("devices", "", ""));
    assert!(screen.device_chosen("revoke-device", "fixture-device", ""));
    // The shared core refuses these names only after the SSH sign-in.
    for name in ["", "two words", "Anna's", "line\nbreak", &"n".repeat(129)] {
        assert!(!screen.device_chosen("name-device", "fixture-device", name));
        assert!(screen.view().status.contains("laptop-2"), "{name}");
    }
    let owner = include_str!("../tray_win/owner_actions.rs");
    let checked = owner.find("device_chosen(action").unwrap();
    assert!(checked < owner.find("sys::ask(").unwrap());
}

#[test]
fn the_icon_waits_for_the_first_reading_and_the_second_copy_hands_over_the_front() {
    let source = include_str!("../tray_win/startup.rs");
    let at = |text: &str| source.find(text).unwrap();
    assert!(at("deliver(Input::Timer);") < at("with_app(App::add_icon);"));
    assert!(at("AllowSetForegroundWindow(process)") < at("PostMessageW(other, WM_SHOW_MENU"));
}

/// The first text of every `tr("…", "…")` in `source`.
fn texts(source: &str) -> Vec<String> {
    source
        .split("tr(")
        .skip(1)
        .filter_map(|rest| {
            let rest = rest.trim_start().strip_prefix('"')?;
            let end = rest.find("\",")?;
            Some(rest[..end].replace("\\\"", "\""))
        })
        .collect()
}

#[test]
fn every_text_of_the_app_has_a_spanish_one() {
    let sources = [
        include_str!("screen.rs"),
        include_str!("failure.rs"),
        include_str!("menu.rs"),
        include_str!("status.rs"),
        include_str!("command.rs"),
        include_str!("invite.rs"),
        include_str!("../tray_win.rs"),
        include_str!("../tray_win/startup.rs"),
        include_str!("../tray_win/controls.rs"),
        include_str!("../tray_win/dialog.rs"),
        include_str!("../tray_win/result_window.rs"),
        include_str!("../tray_win/owner_actions.rs"),
        include_str!("../tray_win/invitation_export.rs"),
    ];
    let mut seen = 0;
    for text in sources.into_iter().flat_map(texts) {
        seen += 1;
        let text: &'static str = text.leak();
        let spanish = l10n::with(Lang::Es, || l10n::tr(text, ""));
        assert!(
            spanish != text || text == "Frivane",
            "no Spanish for: {text}"
        );
    }
    assert!(seen > 80, "only {seen} texts found");
}

#[test]
fn tab_visits_the_main_buttons_before_the_device_ones() {
    let first_device = ALL_BUTTONS.iter().position(|b| b.for_devices()).unwrap();
    assert!(ALL_BUTTONS[first_device..].iter().all(|b| b.for_devices()));
}

fn u32_at(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn the_program_names_itself_frivane_and_asks_for_current_controls() {
    let ico = super::icon::TRAY_ICO;
    let manifest = include_str!("../../build/aegis-tray.manifest");
    let about = resource::About {
        version: "0.3.51",
        name: "Frivane",
        file_name: "aegis-tray.exe",
    };
    assert!(resource::object("mips", ico, manifest, &about).is_err());
    assert!(resource::object("x86_64", &ico[1..], manifest, &about).is_err());
    for (arch, machine, relocation) in [("x86_64", 0x8664, 3), ("aarch64", 0xaa64, 2)] {
        let object = resource::object(arch, ico, manifest, &about).unwrap();
        assert_eq!(u32_at(&object, 0) & 0xffff, machine);
        assert_eq!(&object[20..28], b".rsrc$01");
        assert_eq!(&object[60..68], b".rsrc$02");
        let (tree_size, tree) = (u32_at(&object, 36), u32_at(&object, 40));
        let (data_size, data) = (u32_at(&object, 76), u32_at(&object, 80));
        let fixups = u32_at(&object, 44);
        let count = u32_at(&object, 52) & 0xffff;
        // Seven images, their group, the version and the manifest.
        assert_eq!(count, 10);
        for index in 0..count {
            let at = fixups + 10 * index;
            let entry = u32_at(&object, at);
            assert_eq!(u32_at(&object, at + 4), 2);
            assert_eq!(object[at + 8], relocation);
            assert!(entry + 16 <= tree_size);
            let (offset, size) = (
                u32_at(&object, tree + entry),
                u32_at(&object, tree + entry + 4),
            );
            assert!(size > 0 && offset + size <= data_size);
        }
        let data = &object[data..data + data_size];
        assert!(contains(data, manifest.as_bytes()));
        for text in ["FileDescription", "Frivane", "0.3.51", "VS_VERSION_INFO"] {
            assert!(contains(data, &utf16(text)), "{text}");
        }
        assert!(!contains(data, &utf16("AEGIS")));
    }
    for wanted in ["Common-Controls", "PerMonitorV2", "asInvoker"] {
        assert!(manifest.contains(wanted));
    }
}

#[test]
fn messages_belong_to_the_open_window_and_return_the_keyboard_to_it() {
    let app = include_str!("../tray_win.rs");
    let owner = &app[app.find("fn message_owner()").unwrap()..];
    let owner = &owner[..owner.find("\n}").unwrap()];
    assert!(owner.contains("app.dialog.as_ref()"));
    for text in [
        app,
        include_str!("../tray_win/invitation_export.rs"),
        include_str!("../tray_win/owner_actions.rs"),
    ] {
        for call in text
            .split("sys::message(")
            .skip(1)
            .chain(text.split("sys::ask(").skip(1))
        {
            let first = call.trim_start().split(',').next().unwrap();
            assert!(
                ["message_owner()", "owner", "owner as HWND"].contains(&first),
                "{first}"
            );
        }
    }
}

#[test]
fn a_new_scale_is_drawn_again_when_it_has_settled() {
    let repaint = include_str!("../tray_win/repaint.rs");
    for needed in [
        "RDW_FRAME | RDW_ALLCHILDREN",
        "WM_DPICHANGED | WM_THEMECHANGED => {",
        "SetTimer(hwnd, SETTLED, SETTLE_MS, None)",
        "WM_TIMER if wparam == SETTLED => {",
    ] {
        assert!(repaint.contains(needed), "{needed}");
    }
    for window in [
        include_str!("../tray_win/dialog.rs"),
        include_str!("../tray_win/result_window.rs"),
    ] {
        let procedure = window.split("fn window_proc(").nth(1).unwrap();
        let first = procedure.find("repaint::message(").unwrap();
        assert!(first < procedure.find("match ").unwrap());
    }
}
