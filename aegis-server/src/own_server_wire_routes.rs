//! Render only owned wire routing; lifecycle owns trust/route transitions.
use std::io::{self, Read};
use std::path::Path;

pub fn render(profile: &Path) -> io::Result<String> {
    render_with_port(profile, 9445)
}

pub fn render_with_port(profile: &Path, port: u16) -> io::Result<String> {
    aegis_core::secret_file::trusted_parent(profile)?;
    let mut bytes = Vec::new();
    std::fs::File::open(profile)?
        .take(65_537)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 65_536 {
        return Err(io::Error::other("profile bound"));
    }
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| io::Error::other("profile rejected"))?;
    let path = match value.get("secure_grpc_path") {
        None => String::new(),
        Some(v) => format!(
            "secure_grpc_path = \"{}\"\n",
            v.as_str()
                .filter(|s| aegis_core::wire_route::valid(s))
                .ok_or_else(|| io::Error::other("secure mount rejected"))?
        ),
    };
    // A historical profile retains its already-pinned enrolled mount until
    // lifecycle transition. Legacy shared-token routes are still disabled.
    let root = profile
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| io::Error::other("profile location"))?;
    let same = if value.get("enrollment").is_some() {
        crate::same_tuple::transport(&value, root, port)
            .map_err(|_| io::Error::other("enrollment forwarding rejected"))?
    } else {
        String::new()
    };
    Ok(format!("disable_legacy_paths = true\n{path}websocket_path = \"\"\nwebsocket_path_pool = []\ngrpc_path = \"\"\ngrpc_path_pool = []\nmasque_path = \"\"\nmasque_path_pool = []\n{same}"))
}

#[cfg(test)]
#[path = "own_server_wire_routes_tests.rs"]
mod tests;
