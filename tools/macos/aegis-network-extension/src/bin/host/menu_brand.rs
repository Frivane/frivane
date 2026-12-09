//! Шаблонный знак Frivane. Выбор рисунка сохраняет состояния модели меню.
use crate::appkit::NSImage;
use objc2::rc::Retained;
use objc2::{MainThreadMarker, MainThreadOnly};
use objc2_foundation::{NSData, NSSize};

pub fn image(mtm: MainThreadMarker, symbol: &str) -> Option<Retained<NSImage>> {
    let bytes: &[u8] = match symbol {
        "lock.shield.fill" => include_bytes!("../../../resources/frivane-connected@2x.png"),
        "shield.lefthalf.filled" => include_bytes!("../../../resources/frivane-busy@2x.png"),
        "shield.slash" => include_bytes!("../../../resources/frivane-setup@2x.png"),
        "exclamationmark.shield" => include_bytes!("../../../resources/frivane-attention@2x.png"),
        "xmark.shield.fill" => include_bytes!("../../../resources/frivane-blocked@2x.png"),
        "exclamationmark.shield.fill" => {
            include_bytes!("../../../resources/frivane-expired@2x.png")
        }
        "clock.arrow.circlepath" => include_bytes!("../../../resources/frivane-renewing@2x.png"),
        _ => include_bytes!("../../../resources/frivane-disconnected@2x.png"),
    };
    let image = NSImage::initWithData(NSImage::alloc(mtm), &NSData::with_bytes(bytes))?;
    image.setSize(NSSize::new(18.0, 18.0));
    image.setTemplate(true);
    Some(image)
}
