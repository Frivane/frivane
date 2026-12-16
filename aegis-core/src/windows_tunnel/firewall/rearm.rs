//! Arming that keeps an unchanged persistent policy; the decision and its
//! reason are in [`crate::windows_tunnel_rearm`].
use super::{check, enumerate, owner_matches, protect_control, same, Engine, Memory, PROVIDER};
use crate::windows_tunnel_rearm::{still_armed, Armed, Observed};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    ptr,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

/// Like [`protect_control`], except that the persistent policy `last` armed
/// in this process is kept while the machine still holds it unchanged.
/// Returns whether filters were rewritten. A failed read rewrites.
pub fn protect_control_unless_armed(
    executable: &Path,
    controls: &[SocketAddr],
    last: &mut Option<Armed>,
) -> io::Result<bool> {
    if last.is_some() {
        if let Ok(now) = observe(executable) {
            if still_armed(last.as_ref(), controls, &now) {
                return Ok(false);
            }
        }
    }
    *last = None;
    let filters = protect_control(executable, controls)?;
    *last = Some(Armed::new(controls, filters));
    Ok(true)
}

fn observe(executable: &Path) -> io::Result<Observed> {
    let engine = Engine::open()?;
    let mut now = Observed {
        owned: owner_matches(&engine, PROVIDER, executable)?,
        ..Observed::default()
    };
    for id in enumerate(&engine, PROVIDER)? {
        let mut raw = ptr::null_mut();
        check(unsafe { FwpmFilterGetById0(engine.0, id, &mut raw) })?;
        let _memory = Memory(raw.cast());
        let filter = unsafe { &*raw };
        if filter.flags & (FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_BOOTTIME) == 0 {
            continue;
        }
        now.filters += 1;
        now.disabled += usize::from(filter.flags & FWPM_FILTER_FLAG_DISABLED != 0);
        if filter.action.r#type == FWP_ACTION_PERMIT {
            if let Some(endpoint) = endpoint(filter) {
                now.relay_endpoints.insert(endpoint);
            }
        }
    }
    Ok(now)
}

/// The exact remote address and port a filter pins, if it pins both.
fn endpoint(filter: &FWPM_FILTER0) -> Option<SocketAddr> {
    let (mut ip, mut port) = (None, None);
    for index in 0..filter.numFilterConditions as usize {
        let condition = unsafe { &*filter.filterCondition.add(index) };
        if condition.matchType != FWP_MATCH_EQUAL {
            continue;
        }
        let value = &condition.conditionValue;
        if same(&condition.fieldKey, &FWPM_CONDITION_IP_REMOTE_ADDRESS) {
            if value.r#type == FWP_UINT32 {
                ip = Some(IpAddr::V4(Ipv4Addr::from(unsafe {
                    value.Anonymous.uint32
                })));
            } else if value.r#type == FWP_BYTE_ARRAY16_TYPE {
                let bytes = unsafe { value.Anonymous.byteArray16 };
                if !bytes.is_null() {
                    ip = Some(IpAddr::V6(Ipv6Addr::from(unsafe { (*bytes).byteArray16 })));
                }
            }
        } else if same(&condition.fieldKey, &FWPM_CONDITION_IP_REMOTE_PORT)
            && value.r#type == FWP_UINT16
        {
            port = Some(unsafe { value.Anonymous.uint16 });
        }
    }
    Some(SocketAddr::new(ip?, port?))
}
