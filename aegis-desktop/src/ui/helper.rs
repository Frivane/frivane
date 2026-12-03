use aegis_desktop::{action::Action, Result, HELPER};
use std::io::Write;
use std::process::{Command, Stdio};

pub fn call(action: Action, input: Option<&[u8]>, gui: bool) -> Result<String> {
    let mut progress = if gui {
        Some(super::dialog::progress()?)
    } else {
        None
    };
    let result = execute(action, input);
    if let Some(child) = progress.as_mut() {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(b"100\n");
        }
        let _ = child.wait();
    }
    result
}

fn execute(action: Action, input: Option<&[u8]>) -> Result<String> {
    let helper = if std::path::Path::new(HELPER).exists() {
        HELPER
    } else {
        aegis_desktop::RECOVERY_HELPER
    };
    let mut child = Command::new("/usr/bin/pkexec")
        .args([helper, action.name()])
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(input) = input {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input)?;
        }
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        // Installer refusal text is preserved verbatim; never an invitation.
        return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
    }
    Ok(String::from_utf8(output.stdout)?)
}
