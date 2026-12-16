//! The user chooses where an invitation goes; never copies to the clipboard.
use super::*;
use std::path::Path;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetSaveFileNameW, OFN_EXPLORER, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};

fn choose(owner: HWND) -> Option<PathBuf> {
    let mut filename = vec![0u16; 32768];
    let default = wide("device.aegis-invite");
    filename[..default.len()].copy_from_slice(&default);
    let title = wide(tr("Save invitation", "Сохранить приглашение"));
    let extension = wide("aegis-invite");
    let filter = wide("Frivane\0*.aegis-invite\0\0");
    let mut dialog: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    dialog.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    dialog.hwndOwner = owner;
    dialog.lpstrTitle = title.as_ptr();
    dialog.lpstrFilter = filter.as_ptr();
    dialog.lpstrDefExt = extension.as_ptr();
    dialog.lpstrFile = filename.as_mut_ptr();
    dialog.nMaxFile = filename.len() as u32;
    dialog.Flags = OFN_EXPLORER | OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST;
    // All buffers outlive this modal dialog. Existing files are refused by save().
    (unsafe { GetSaveFileNameW(&mut dialog) } != 0)
        .then(|| PathBuf::from(sys::from_wide(&filename)))
}

pub(super) fn save(dir: &Path) {
    let owner = with_app(|app| app.dialog.as_ref().map(|d| d.hwnd)).flatten();
    let Some(destination) = owner.and_then(choose) else {
        return;
    };
    match crate::tray::export::save(dir, &destination) {
        Ok(()) => {
            with_app(|app| {
                if let Some(dialog) = app.dialog.as_mut() {
                    dialog.screen.invitation_saved();
                    dialog.render();
                }
            });
            sys::message(message_owner(), tr("Invitation saved", "Приглашение сохранено"),
                tr("Send the saved file only to the invited device. It works once. The clipboard was not changed.",
                   "Отправьте сохранённый файл только приглашённому устройству. Он одноразовый. Буфер обмена не изменён."), Kind::Info);
        }
        Err(_) => sys::message(
            message_owner(),
            tr("Save invitation", "Сохранить приглашение"),
            tr(
                "The invitation could not be saved. Try again; the private copy is retained.",
                "Приглашение не удалось сохранить. Повторите: личная копия сохранена.",
            ),
            Kind::Error,
        ),
    }
}
