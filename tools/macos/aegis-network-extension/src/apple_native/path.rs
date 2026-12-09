//! Resolve the already pinned physical interface without a DNS or route lookup.
use super::ffi::{self, Object, Raw};
use block2::RcBlock;
use dispatch2::DispatchQueue;
use std::{
    ffi::CStr,
    io,
    sync::{Arc, Mutex},
};

#[derive(Clone)]
pub(super) struct Binding {
    pub name: String,
    pub index: u32,
    pub loopback: bool,
}

impl Binding {
    pub fn physical(name: &str, index: u32) -> io::Result<Self> {
        crate::relay_socket::RelayInterface::physical(name, index).map_err(|_| unresolved())?;
        let addresses = crate::relay_socket::interface_addresses()?;
        if !addresses
            .iter()
            .any(|a| a.name == name && a.up && !a.loopback && !a.point_to_point)
        {
            return Err(unresolved());
        }
        Ok(Self {
            name: name.into(),
            index,
            loopback: false,
        })
    }

    pub async fn resolve(&self, queue: &DispatchQueue) -> io::Result<Object> {
        // SAFETY: monitor is owned until this future completes or is dropped.
        let monitor = Monitor(unsafe {
            Object::owned(if self.loopback {
                ffi::nw_path_monitor_create_with_type(4)
            } else {
                ffi::nw_path_monitor_create()
            })?
        });
        let (tx, rx) = tokio::sync::oneshot::channel();
        {
            let tx = Arc::new(Mutex::new(Some(tx)));
            let binding = self.clone();
            let handler = RcBlock::new(move |path: Raw| {
                if let Some(tx) = tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    // SAFETY: path and enumerated interfaces are live in this callback.
                    let result = unsafe { find(path, &binding) }.ok_or_else(unresolved);
                    let _ = tx.send(result);
                }
            });
            // SAFETY: NW copies the handler, retains the queue, and accepts this
            // private monitor's configuration before start.
            unsafe {
                if !self.loopback {
                    ffi::nw_path_monitor_prohibit_interface_type(monitor.0.raw(), 0);
                    ffi::nw_path_monitor_prohibit_interface_type(monitor.0.raw(), 4);
                }
                ffi::nw_path_monitor_set_queue(monitor.0.raw(), queue);
                ffi::nw_path_monitor_set_update_handler(monitor.0.raw(), &handler);
                ffi::nw_path_monitor_start(monitor.0.raw());
            }
        }
        rx.await.map_err(|_| unresolved())?
    }
}

fn unresolved() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "relay_interface_unresolved")
}

struct Monitor(Object);
impl Drop for Monitor {
    fn drop(&mut self) {
        // SAFETY: this guard owns the live monitor and cancels before release.
        unsafe { ffi::nw_path_monitor_cancel(self.0.raw()) }
    }
}

unsafe fn find(path: Raw, binding: &Binding) -> Option<Object> {
    if ffi::nw_path_get_status(path) != 1 {
        return None;
    }
    let found = std::rc::Rc::new(std::cell::RefCell::new(None));
    let collected = found.clone();
    let binding = binding.clone();
    let enumerate = RcBlock::new(move |interface: Raw| {
        let name = ffi::nw_interface_get_name(interface);
        let kind = ffi::nw_interface_get_type(interface);
        let allowed = matches!(kind, 1..=3) || (binding.loopback && kind == 4);
        if allowed
            && !name.is_null()
            && CStr::from_ptr(name).to_bytes() == binding.name.as_bytes()
            && ffi::nw_interface_get_index(interface) == binding.index
        {
            *collected.borrow_mut() = Object::owned(ffi::nw_retain(interface)).ok();
            return objc2::runtime::Bool::NO;
        }
        objc2::runtime::Bool::YES
    });
    ffi::nw_path_enumerate_interfaces(path, &enumerate);
    drop(enumerate);
    std::rc::Rc::into_inner(found).and_then(|cell| cell.into_inner())
}

/// The connection's path must still name only the required interface. Called
/// at ready and on every path update; a lost binding never migrates silently.
pub(super) unsafe fn matches(path: Raw, binding: &Binding) -> bool {
    if path.is_null() || ffi::nw_path_get_status(path) != 1 {
        return false;
    }
    let indexes = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let collected = indexes.clone();
    let enumerate = RcBlock::new(move |interface: Raw| {
        collected
            .borrow_mut()
            .push(ffi::nw_interface_get_index(interface));
        objc2::runtime::Bool::new(collected.borrow().len() < 32)
    });
    ffi::nw_path_enumerate_interfaces(path, &enumerate);
    drop(enumerate);
    let indexes = indexes.borrow();
    !indexes.is_empty() && indexes.len() < 32 && indexes.iter().all(|i| *i == binding.index)
}
