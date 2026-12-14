//! Plain next steps for refusals from the boot-policy tools. The tools print
//! a JSON refusal with a code; the desktop showed only that raw text.
use crate::distro::Distro;

pub fn explain(distro: &dyn Distro, error: &str) -> String {
    let Some((code, text)) = distro
        .known_refusals()
        .iter()
        .find(|(code, _)| names(error, code))
    else {
        return error.to_owned();
    };
    let mut out = format!("{error}\nWhat to do: {text}");
    if *code == "kernel_unreviewed" {
        if let Ok(kernel) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
            out.push_str(&format!(" Running kernel: {}.", kernel.trim()));
        }
    }
    out
}

fn names(error: &str, code: &str) -> bool {
    error.contains(&format!("\"code\":\"{code}\""))
        || error.contains(&format!("\"code\": \"{code}\""))
}

#[cfg(test)]
#[path = "refusal_tests.rs"]
mod tests;
