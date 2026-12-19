use super::language::tr;
use aegis_desktop::Result;
use std::process::{Command, Stdio};

pub fn show(kind: &str, text: &str) -> Result<bool> {
    Ok(Command::new("/usr/bin/zenity")
        .args([
            kind,
            "--title=Frivane",
            "--no-markup",
            "--width=520",
            "--text",
            text,
        ])
        .stdin(Stdio::null())
        .status()?
        .success())
}

pub fn file(save: bool) -> Result<Option<String>> {
    let mut cmd = Command::new("/usr/bin/zenity");
    cmd.args([
        "--file-selection",
        "--title",
        if save {
            tr("Save Diagnostics", "Диагностика — сохранить журнал")
        } else {
            tr("Join with Invitation", "Присоединиться по приглашению")
        },
    ]);
    if save {
        cmd.args(["--save", "--filename=Frivane-diagnostics.txt"]);
    } else {
        cmd.arg("--file-filter=Frivane | *.aegis-invite");
    }
    let out = cmd.output()?;
    if !out.status.success() {
        return Ok(None);
    }
    Ok(Some(
        String::from_utf8(out.stdout)?
            .trim_end_matches('\n')
            .to_owned(),
    ))
}

pub fn menu(text: &str) -> Result<Option<String>> {
    let out = Command::new("/usr/bin/zenity")
        .args([
            "--list",
            "--title=Frivane",
            "--width=560",
            "--height=620",
            "--no-markup",
            "--text",
            text,
            "--hide-column=1",
            "--print-column=1",
            "--column=Action",
            "--column=Frivane",
            "join",
            tr("Join with Invitation", "Присоединиться по приглашению"),
            "resume",
            tr("Continue setup", "Продолжить настройку"),
            "connect",
            tr("Connect", "Подключить"),
            "disconnect",
            tr("Disconnect", "Отключить"),
            "watch",
            super::language::tr3("Brain activity", "Активность Brain", "Actividad de Brain"),
            "details",
            super::language::tr3("View details", "Подробнее", "Ver detalles"),
            "diagnostics",
            super::language::tr3(
                "Run diagnostics",
                "Запустить диагностику",
                "Ejecutar diagnóstico",
            ),
            "uninstall",
            tr("Uninstall Frivane", "Удалить Frivane"),
        ])
        .output()?;
    Ok(out
        .status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned()))
}

pub fn progress() -> Result<std::process::Child> {
    Ok(Command::new("/usr/bin/zenity")
        .args([
            "--progress",
            "--pulsate",
            "--auto-close",
            "--no-cancel",
            "--title=Frivane",
            "--no-markup",
            "--text",
            tr(
                "Working… Please wait.",
                "Выполняется… Пожалуйста, подождите.",
            ),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?)
}
