//! Read-only CLI; no provision/apply operation and no untrusted --root input.
use super::Receipt;

pub struct Output {
    pub bytes: Vec<u8>,
    pub exit_code: i32,
}

#[cfg(any(target_os = "linux", test))]
fn encode(
    value: &impl serde::Serialize,
    exit_code: i32,
) -> std::result::Result<Output, &'static str> {
    let mut bytes = serde_json::to_vec(value).map_err(|_| "receipt_encoding")?;
    bytes.push(b'\n');
    Ok(Output { bytes, exit_code })
}

pub fn execute(arguments: &[String]) -> std::result::Result<Output, &'static str> {
    let words: Vec<_> = arguments.iter().map(String::as_str).collect();
    #[cfg(target_os = "linux")]
    match words.as_slice() {
        [action @ ("gate" | "gate-classic"), nonce] => {
            let result = super::gate::run(*action == "gate-classic", nonce);
            return gate_output(result);
        }
        ["bind-classic-boot"] => {
            use std::io::Read;
            let mut raw = Vec::new();
            std::io::stdin()
                .take(16385)
                .read_to_end(&mut raw)
                .map_err(|_| "owned_boot_binding")?;
            super::need(raw.len() <= 16384, "owned_boot_binding")?;
            let binding = super::decode(&raw)?;
            return encode(&super::owned_boot::bind(binding)?, 0);
        }
        ["boot-receipt", nonce, closure, previous] => {
            return encode(&super::host_boot::verify(nonce, closure, previous)?, 0);
        }
        [action @ ("factory-classic" | "verify-classic-extension"), nonce] => {
            use std::io::Read;
            let mut raw = Vec::new();
            std::io::stdin()
                .take((8 << 20) + 1)
                .read_to_end(&mut raw)
                .map_err(|_| "factory_input")?;
            super::need(raw.len() <= 8 << 20, "factory_input")?;
            let prepared = if *action == "factory-classic" {
                super::factory::prepare(
                    nonce,
                    std::str::from_utf8(&raw).map_err(|_| "factory_input")?,
                )?
            } else {
                let request: super::factory::Request = super::decode(&raw)?;
                let value = super::factory::prepare(nonce, &request.late_script)?;
                value.verify(&request.entries)?;
                value
            };
            return encode(&prepared, 0);
        }
        ["freeze-plan", nonce] => {
            super::need(super::boot::hex(nonce), "image_nonce")?;
            let plan = super::frozen::plan()?;
            return encode(
                &serde_json::json!({"plan": plan,
                "parent_classic": super::frozen::parent_invocation(true, nonce)?,
                "parent_dracut": super::frozen::parent_invocation(false, nonce)?,
                "parent_classic_fragment": super::frozen::parent_fragment(true, nonce)?,
                "parent_dracut_fragment": super::frozen::parent_fragment(false, nonce)?,
                "whole_image_verified": false, "host_admission": false}),
                0,
            );
        }
        _ => {}
    }
    #[cfg(not(target_os = "linux"))]
    let _ = words;
    Ok(Output {
        bytes: run(arguments)?,
        exit_code: 0,
    })
}

#[cfg(any(target_os = "linux", test))]
fn gate_output(
    result: super::Result<super::boot::Marker>,
) -> std::result::Result<Output, &'static str> {
    match result {
        Ok(marker) => encode(
            &serde_json::json!({"schema": "aegis_cloud_inert_gate_v1",
            "status": "passed", "boot": marker}),
            0,
        ),
        Err(reason) => encode(
            &serde_json::json!({"schema": "aegis_cloud_inert_gate_v1",
            "status": "refused", "reason": reason}),
            78,
        ),
    }
}

pub fn run(arguments: &[String]) -> std::result::Result<Vec<u8>, &'static str> {
    let receipt: Receipt = match arguments
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["inspect"] => super::inspect_host(),
        #[cfg(target_os = "linux")]
        ["mounted-root"] => super::inspect_mounted(false),
        #[cfg(target_os = "linux")]
        ["mounted-root-classic"] => super::inspect_mounted(true),
        _ => return Err("cloud_inert_arguments"),
    };
    let mut bytes = serde_json::to_vec(&receipt).map_err(|_| "receipt_encoding")?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    #[test]
    fn negative_inspection_is_never_a_successful_gate() {
        let output = super::gate_output(Err("cloud_executable_present")).unwrap();
        assert_eq!(output.exit_code, 78);
        let value: serde_json::Value = serde_json::from_slice(&output.bytes).unwrap();
        assert_eq!(value["status"], "refused");
        for args in [["gate-classic", "/tmp"], ["freeze-plan", "--root"]] {
            // Read-only inspection has no gate alias and cannot return rc0 for it.
            assert!(super::run(&args.map(String::from)).is_err());
        }
    }
}
