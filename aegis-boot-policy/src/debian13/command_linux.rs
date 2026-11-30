use super::{json, Output, Result};
use crate::debian13::error::{need, refuse};
use crate::debian13::{archive, gate, host::Host, process, reader::Reader, sources::digest};
use std::collections::BTreeMap;

struct Options<'a> {
    action: &'a str,
    values: BTreeMap<&'a str, &'a str>,
}

impl<'a> Options<'a> {
    fn parse(arguments: &'a [String]) -> Result<Self> {
        let action = arguments
            .first()
            .ok_or_else(|| refuse("arguments"))?
            .as_str();
        need(
            [
                "collect",
                "inspect",
                "verify-archive",
                "prepare-archive",
                "gate-cmdline",
                "gate-late",
            ]
            .contains(&action),
            "arguments",
        )?;
        let mut values = BTreeMap::new();
        for pair in arguments[1..].chunks(2) {
            need(
                pair.len() == 2 && values.insert(pair[0].as_str(), pair[1].as_str()).is_none(),
                "arguments",
            )?;
        }
        let required: &[&str] = match action {
            "gate-cmdline" => &[],
            "gate-late" => &["--generation"],
            "collect" => &["--gate", "--gate-sha256"],
            "inspect" => &["--gate", "--gate-sha256", "--before"],
            _ => &[
                "--gate",
                "--gate-sha256",
                "--before",
                "--image",
                "--kernel",
                "--generation",
            ],
        };
        need(
            values.len() == required.len() && required.iter().all(|key| values.contains_key(key)),
            "arguments",
        )?;
        Ok(Self { action, values })
    }
    fn get(&self, name: &str) -> &'a str {
        self.values[name]
    }
}

fn program(reader: &mut Reader, path: &str, expected: &str) -> Result<Vec<u8>> {
    archive::generation(expected)?;
    let bytes = reader.read(path, 32 << 20, 0o755)?;
    need(digest(&bytes) == expected, "program_identity")?;
    archive::elf::executable(&bytes)?;
    Ok(bytes)
}

fn inspect(host: &mut Host, before: Option<&str>) -> Result<()> {
    host.kernel_sources()?;
    host.cloud_absent()?;
    gate::cmdline()?;
    host.framework()?;
    let namespaces = process::namespace()?;
    host.init_target()?;
    process::manager(host)?;
    if let Some(before) = before {
        host.before(before)?;
    }
    host.finish()?;
    process::revalidate_namespace(&namespaces)
}

pub(super) fn run(arguments: &[String]) -> Result<Output> {
    if arguments
        .first()
        .is_some_and(|argument| argument == "policy")
    {
        return crate::debian13::policy::run(&arguments[1..]);
    }
    let options = Options::parse(arguments)?;
    if options.action == "gate-cmdline" {
        gate::early()?;
        return json(&serde_json::json!({"status":"qualified"}));
    }
    if options.action == "gate-late" {
        gate::late(options.get("--generation"))?;
        return json(&serde_json::json!({"status":"qualified"}));
    }
    need(
        unsafe { libc::geteuid() } == 0 && unsafe { libc::getegid() } == 0,
        "root_required",
    )?;
    let mut reader = Reader::system()?;
    let gate = program(
        &mut reader,
        options.get("--gate"),
        options.get("--gate-sha256"),
    )?;
    let mut host = Host::open("", digest(&gate))?;
    if options.action == "collect" {
        let result = (|| {
            let namespaces = process::namespace()?;
            host.cloud_absent()?;
            gate::cmdline()?;
            host.framework()?;
            host.kernel_sources()?;
            host.init_target()?;
            host.finish()?;
            process::revalidate_namespace(&namespaces)?;
            host.receipt.status = "absence_prepared".into();
            Ok::<(), crate::debian13::error::Error>(())
        })();
        if let Err(error) = result {
            host.receipt.status = "refused".into();
            host.receipt.diagnostics.push(error);
        }
        reader.revalidate()?;
        return json(&host.receipt);
    }
    inspect(&mut host, Some(options.get("--before")))?;
    if options.action == "inspect" {
        reader.revalidate()?;
        return json(&host.receipt);
    }
    let kernel = options.get("--kernel");
    need(kernel == host.receipt.kernel, "kernel_unreviewed")?;
    let nonce = options.get("--generation");
    archive::generation(nonce)?;
    let raw = reader.read_any_mode(options.get("--image"), 128 << 20)?.0;
    let entries = archive::decode(&mut host, &raw)?;
    if options.action == "prepare-archive" {
        let entries = archive::prepare(&mut host, entries, kernel, nonce, &gate)?;
        let bytes = archive::newc::encode(&entries)?;
        reader.revalidate()?;
        Ok(Output {
            bytes,
            binary: true,
        })
    } else {
        archive::verify(&mut host, &entries, kernel, nonce, &gate)?;
        reader.revalidate()?;
        json(&archive::VerifiedArchive {
            schema: super::PROTOCOL,
            profile: crate::debian13::PROFILE,
            kernel: kernel.into(),
            generation: nonce.into(),
            image_sha256: digest(&raw),
            leaves: entries.len(),
            installed_acceptance: false,
        })
    }
}

#[cfg(test)]
#[path = "tests/command_tests.rs"]
mod tests;
