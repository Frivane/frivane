//! Open the aegis-tun adapter and move packets through its shared rings.
//! Packet-engine callers keep the existing `receive` / `send` contract.
use crate::aegis_tun_ring::{
    self, CreateRequest, CreateResponse, ExchangeResponse, RingError, RingSession, ABI_VERSION,
    DEFAULT_CAPACITY, HEADER_BYTES, IOCTL_CREATE, IOCTL_DELETE, IOCTL_EXCHANGE,
};
use std::{
    ffi::c_void,
    io,
    mem::size_of,
    ptr,
    sync::atomic::{AtomicI32, Ordering},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Devices::{
        DeviceAndDriverInstallation::{
            CM_Enable_DevNode, CM_Get_DevNode_Status, CM_Locate_DevNodeW, CM_LOCATE_DEVNODE_NORMAL,
            CM_PROB_DISABLED, CR_SUCCESS,
        },
        Enumeration::Pnp::{
            SWDeviceCapabilitiesDriverRequired, SWDeviceCapabilitiesSilentInstall, SwDeviceClose,
            SwDeviceCreate, HSWDEVICE, SW_DEVICE_CREATE_INFO,
        },
    },
    Foundation::{
        CloseHandle, FALSE, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, TRUE,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    NetworkManagement::{IpHelper::ConvertInterfaceLuidToIndex, Ndis::NET_LUID_LH},
    Storage::FileSystem::{CreateFileW, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING},
    System::{
        Memory::{
            MapViewOfFile, UnmapViewOfFile, FILE_MAP_READ, FILE_MAP_WRITE,
            MEMORY_MAPPED_VIEW_ADDRESS,
        },
        Threading::{CreateEventW, SetEvent, WaitForMultipleObjects, WaitForSingleObject},
        IO::DeviceIoControl,
    },
};

// The first SwDeviceCreate also installs the driver package, which can take
// longer than a plain device start (review L9).
const CREATE_WAIT_MS: u32 = 30_000;
const DEVICE_WAIT: Duration = Duration::from_secs(5);
const INTERFACE_WAIT: Duration = Duration::from_secs(5);

struct CreateWait {
    event: HANDLE,
    result: AtomicI32,
}

struct DeviceGuard {
    software: HSWDEVICE,
    file: HANDLE,
    section: HANDLE,
    recv_event: HANDLE,
    peer_lost: HANDLE,
    send_event: HANDLE,
    view: MEMORY_MAPPED_VIEW_ADDRESS,
    mapped: bool,
    delete_request: Option<CreateRequest>,
}

pub struct AegisTun {
    session: RingSession,
    guard: DeviceGuard,
    pub luid: u64,
    dropped_full: u64,
    dropped_invalid: u64,
}

impl AegisTun {
    pub fn open(name: &str, mtu: u32) -> io::Result<Self> {
        let request = aegis_tun_ring::create_request(name, mtu, DEFAULT_CAPACITY)
            .map_err(|_| invalid("adapter name or tunnel MTU rejected"))?;
        let mut guard = DeviceGuard::empty();
        guard.software = create_software_device(name)?;
        enable_device(name)?;
        let (created, returned) = bind_adapter(&mut guard.file, &request)?;
        // Review L3: the driver has bound this handle to an adapter. From here
        // on, dropping the guard sends IOCTL_DELETE, even when the response is
        // rejected below.
        guard.delete_request = Some(request);
        if returned != size_of::<CreateResponse>() as u32
            || created.abi_version != ABI_VERSION
            || created.mtu != mtu
            || created.capacity != DEFAULT_CAPACITY
            || created.luid == 0
        {
            return Err(invalid("aegis-tun create response rejected"));
        }
        let mut exchange = ExchangeResponse {
            abi_version: 0,
            mtu: 0,
            capacity: 0,
            header_bytes: 0,
            mapping_bytes: 0,
            pad: 0,
            section: 0,
            recv_event: 0,
            peer_lost: 0,
            send_event: 0,
        };
        let returned = ioctl(guard.file, IOCTL_EXCHANGE, &request, &mut exchange)?;
        // Review L3: the driver opened these handles in this process. Own all
        // of them before judging the response, so no error path leaks one.
        guard.section = adopt_handle(exchange.section);
        guard.recv_event = adopt_handle(exchange.recv_event);
        guard.peer_lost = adopt_handle(exchange.peer_lost);
        guard.send_event = adopt_handle(exchange.send_event);
        let mapping_bytes = aegis_tun_ring::mapping_len(created.capacity);
        let handles = [
            guard.section,
            guard.recv_event,
            guard.peer_lost,
            guard.send_event,
        ];
        if returned != size_of::<ExchangeResponse>() as u32
            || exchange.abi_version != ABI_VERSION
            || exchange.mtu != mtu
            || exchange.capacity != created.capacity
            || exchange.header_bytes != HEADER_BYTES
            || exchange.mapping_bytes != mapping_bytes as u32
            || handles.iter().any(|handle| handle.is_null())
        {
            return Err(invalid("aegis-tun ring exchange rejected"));
        }
        let view = unsafe {
            MapViewOfFile(
                guard.section,
                FILE_MAP_READ | FILE_MAP_WRITE,
                0,
                0,
                mapping_bytes,
            )
        };
        if view.Value.is_null() {
            return Err(io::Error::last_os_error());
        }
        guard.view = view;
        guard.mapped = true;
        let session =
            unsafe { RingSession::bind(view.Value.cast(), mapping_bytes) }.map_err(ring_io)?;
        let luid = wait_interface(created.luid)?;
        Ok(Self {
            session,
            guard,
            luid,
            dropped_full: 0,
            dropped_invalid: 0,
        })
    }

    /// Never blocks. Returns the next packet from the host, `Ok(None)` when
    /// the ring is empty, or `BrokenPipe` once the driver stopped the session
    /// (it publishes the stopped state before it lets go of the mapping).
    pub fn receive(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.session.read_recv().map_err(ring_io)
    }

    /// Waits until the host queues a packet, the session ends, or `timeout`
    /// passes. The engine calls this once per idle iteration, never per
    /// packet. The kernel signals `recv_event` only while `recv_waiting` is
    /// set, and arming rechecks the ring, so a queued packet is never missed.
    pub fn wait_readable(&mut self, timeout: Duration) -> io::Result<()> {
        self.wait_readable_or(timeout, None).map(drop)
    }

    /// As `wait_readable`, and also ends when `also` is signalled; returns
    /// whether it was. The engine passes the relay bridges' event here.
    pub fn wait_readable_or(
        &mut self,
        timeout: Duration,
        also: Option<HANDLE>,
    ) -> io::Result<bool> {
        if self.session.arm_recv_wait() {
            return Ok(false);
        }
        let mut handles = [self.guard.recv_event, self.guard.peer_lost, ptr::null_mut()];
        let count = match also {
            Some(handle) => {
                handles[2] = handle;
                3
            }
            None => 2,
        };
        // u32::MAX is INFINITE; a bounded wait stays below it.
        let millis = u32::try_from(timeout.as_millis())
            .unwrap_or(u32::MAX)
            .min(u32::MAX - 1);
        let waited = unsafe { WaitForMultipleObjects(count, handles.as_ptr(), FALSE, millis) };
        self.session.disarm_recv_wait();
        if waited == WAIT_OBJECT_0 || waited == WAIT_TIMEOUT {
            Ok(false)
        } else if waited == WAIT_OBJECT_0 + 1 {
            Err(stopped())
        } else if count == 3 && waited == WAIT_OBJECT_0 + 2 {
            Ok(true)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Never blocks. A full ring or a packet outside `20..=MTU` is dropped
    /// and counted: it returns `WouldBlock`, which the engine counts as a
    /// drop instead of stopping the tunnel. ABI v2 has no "space available"
    /// signal, so nothing waits for room.
    pub fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        match self.session.write_send(packet) {
            Ok(()) => {
                self.wake_kernel();
                Ok(())
            }
            Err(error) => {
                match error {
                    RingError::Full => self.dropped_full += 1,
                    RingError::Rejected => self.dropped_invalid += 1,
                    RingError::Stopped | RingError::Corrupt => {}
                }
                Err(error.into_send_io())
            }
        }
    }

    /// Packets dropped by `send`: (ring full, length outside `20..=MTU`).
    pub fn send_drops(&self) -> (u64, u64) {
        (self.dropped_full, self.dropped_invalid)
    }
}

impl AegisTun {
    /// The kernel consumer sleeps only after publishing SEND_WAITING; a
    /// failed SetEvent is covered by its one-second safety poll.
    fn wake_kernel(&self) {
        if self.session.send_wakeup_needed() {
            unsafe { SetEvent(self.guard.send_event) };
        }
    }
}

impl Drop for AegisTun {
    fn drop(&mut self) {
        self.session.request_stop();
    }
}

impl DeviceGuard {
    fn empty() -> Self {
        Self {
            software: ptr::null_mut(),
            file: INVALID_HANDLE_VALUE,
            section: ptr::null_mut(),
            recv_event: ptr::null_mut(),
            peer_lost: ptr::null_mut(),
            send_event: ptr::null_mut(),
            view: MEMORY_MAPPED_VIEW_ADDRESS {
                Value: ptr::null_mut(),
            },
            mapped: false,
            delete_request: None,
        }
    }
}

impl Drop for DeviceGuard {
    fn drop(&mut self) {
        if let Some(request) = self.delete_request.take() {
            if !self.file.is_null() && self.file != INVALID_HANDLE_VALUE {
                let mut returned = 0u32;
                unsafe {
                    DeviceIoControl(
                        self.file,
                        IOCTL_DELETE,
                        &request as *const CreateRequest as *const c_void,
                        size_of::<CreateRequest>() as u32,
                        ptr::null_mut(),
                        0,
                        &mut returned,
                        ptr::null_mut(),
                    );
                }
            }
        }
        if self.mapped {
            unsafe { UnmapViewOfFile(self.view) };
            self.mapped = false;
        }
        close_handle(&mut self.section);
        close_handle(&mut self.recv_event);
        close_handle(&mut self.peer_lost);
        close_handle(&mut self.send_event);
        close_handle(&mut self.file);
        if !self.software.is_null() {
            unsafe { SwDeviceClose(self.software) };
            self.software = ptr::null_mut();
        }
    }
}

fn create_software_device(name: &str) -> io::Result<HSWDEVICE> {
    let guid = aegis_tun_ring::stable_adapter_guid(name);
    let instance = wide(&aegis_tun_ring::instance_id(&guid))?;
    let description = wide(name)?;
    let enumerator = wide("AEGIS")?;
    let parent = wide("HTREE\\ROOT\\0")?;
    let mut hardware: Vec<u16> = "AEGIS\\TUN".encode_utf16().collect();
    hardware.push(0);
    hardware.push(0);
    let event = unsafe { CreateEventW(ptr::null(), TRUE, FALSE, ptr::null()) };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    let wait = Box::new(CreateWait {
        event,
        result: AtomicI32::new(i32::MIN),
    });
    let mut device: HSWDEVICE = ptr::null_mut();
    let info = SW_DEVICE_CREATE_INFO {
        cbSize: size_of::<SW_DEVICE_CREATE_INFO>() as u32,
        pszInstanceId: instance.as_ptr(),
        pszzHardwareIds: hardware.as_ptr(),
        pszzCompatibleIds: ptr::null(),
        pContainerId: ptr::null(),
        CapabilityFlags: (SWDeviceCapabilitiesSilentInstall | SWDeviceCapabilitiesDriverRequired)
            as u32,
        pszDeviceDescription: description.as_ptr(),
        pszDeviceLocation: ptr::null(),
        pSecurityDescriptor: ptr::null(),
    };
    let created = unsafe {
        SwDeviceCreate(
            enumerator.as_ptr(),
            parent.as_ptr(),
            &info,
            0,
            ptr::null(),
            Some(on_software_device),
            &*wait as *const CreateWait as *const c_void,
            &mut device,
        )
    };
    if created < 0 || device.is_null() {
        if !device.is_null() {
            unsafe { SwDeviceClose(device) };
        }
        let mut event = event;
        close_handle(&mut event);
        return Err(invalid("aegis-tun software device was not created"));
    }
    // The lifetime stays the documented default, SWDeviceLifetimeHandle:
    // closing this handle makes PnP surprise-remove the device. Process exit
    // is expected to close it the same way; the test-PC acceptance confirms
    // it. SwDeviceSetLifetime may only be called after the create callback,
    // so it is not called at all.
    let waited = unsafe { WaitForSingleObject(event, CREATE_WAIT_MS) };
    if waited != WAIT_OBJECT_0 {
        unsafe { SwDeviceClose(device) };
        if unsafe { WaitForSingleObject(event, 2_000) } != WAIT_OBJECT_0 {
            std::mem::forget(wait);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "aegis-tun software device creation timed out",
            ));
        }
        let mut event = event;
        close_handle(&mut event);
        return Err(invalid("aegis-tun software device creation failed"));
    }
    let result = wait.result.load(Ordering::Acquire);
    let mut event = event;
    close_handle(&mut event);
    if result != 0 {
        unsafe { SwDeviceClose(device) };
        return Err(invalid("aegis-tun software device creation failed"));
    }
    Ok(device)
}

/// Clears a persistent "disabled" mark left on the device node. Windows keeps
/// it in the registry after the node is gone, and a node that is not present
/// cannot be enabled again by Device Manager, so without this a single
/// "Disable" in Network Connections would block every later connection.
fn enable_device(name: &str) -> io::Result<()> {
    let guid = aegis_tun_ring::stable_adapter_guid(name);
    let path = wide(&format!(
        "SWD\\AEGIS\\{}",
        aegis_tun_ring::instance_id(&guid)
    ))?;
    let (mut node, mut status, mut problem) = (0u32, 0u32, 0u32);
    let found = unsafe { CM_Locate_DevNodeW(&mut node, path.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) };
    if found != CR_SUCCESS {
        return Err(invalid("aegis-tun device node was not found"));
    }
    let read = unsafe { CM_Get_DevNode_Status(&mut status, &mut problem, node, 0) };
    if read != CR_SUCCESS {
        return Err(invalid("aegis-tun device state was not read"));
    }
    if problem == CM_PROB_DISABLED && unsafe { CM_Enable_DevNode(node, 0) } != CR_SUCCESS {
        return Err(invalid("aegis-tun device is disabled in Windows"));
    }
    Ok(())
}

unsafe extern "system" fn on_software_device(
    _device: HSWDEVICE,
    result: windows_sys::core::HRESULT,
    context: *const c_void,
    _instance: windows_sys::core::PCWSTR,
) {
    if context.is_null() {
        return;
    }
    let wait = unsafe { &*context.cast::<CreateWait>() };
    wait.result.store(result, Ordering::Release);
    unsafe { SetEvent(wait.event) };
}

fn open_control_device() -> io::Result<HANDLE> {
    let path = wide("\\\\.\\AegisTun")?;
    let deadline = Instant::now() + DEVICE_WAIT;
    loop {
        let file = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if !file.is_null() && file != INVALID_HANDLE_VALUE {
            return Ok(file);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::last_os_error());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// The control device belongs to the driver, not to one adapter. While another
/// adapter is up, or a previous one is still leaving, it opens before this
/// adapter has started, and the driver answers "not found". Every attempt uses
/// a fresh handle, because an old one would keep a leaving driver loaded.
fn bind_adapter(file: &mut HANDLE, request: &CreateRequest) -> io::Result<(CreateResponse, u32)> {
    let deadline = Instant::now() + DEVICE_WAIT;
    loop {
        *file = open_control_device()?;
        let mut created = CreateResponse {
            abi_version: 0,
            mtu: 0,
            capacity: 0,
            pad: 0,
            luid: 0,
        };
        match ioctl(*file, IOCTL_CREATE, request, &mut created) {
            Ok(returned) => return Ok((created, returned)),
            Err(error) if error.kind() != io::ErrorKind::NotFound || Instant::now() >= deadline => {
                return Err(error)
            }
            Err(_) => close_handle(file),
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Returns the number of bytes the driver wrote. Callers check it only after
/// taking ownership of whatever the call may have created.
fn ioctl<T, O>(file: HANDLE, code: u32, input: &T, output: &mut O) -> io::Result<u32> {
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            file,
            code,
            input as *const T as *const c_void,
            size_of::<T>() as u32,
            output as *mut O as *mut c_void,
            size_of::<O>() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(returned)
}

/// Review M1: the adapter is the one whose NET_LUID the driver returned for
/// the SwDevice it bound, matched in the kernel by the instance ID derived
/// from the name. The interface alias is not used: nothing sets it, and a
/// leftover adapter with the same alias (an old Wintun "AEGIS") must not be
/// picked up. This only waits until the IP stack has registered the LUID.
fn wait_interface(luid: u64) -> io::Result<u64> {
    let value = NET_LUID_LH { Value: luid };
    let deadline = Instant::now() + INTERFACE_WAIT;
    loop {
        let mut index = 0u32;
        if unsafe { ConvertInterfaceLuidToIndex(&value, &mut index) } == 0 && index != 0 {
            return Ok(luid);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "aegis-tun interface did not appear",
            ));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// 0 and INVALID_HANDLE_VALUE (all ones) are not handles. Anything else the
/// driver returned belongs to this process from now on.
fn adopt_handle(value: u64) -> HANDLE {
    if value == 0 || value == u64::MAX {
        ptr::null_mut()
    } else {
        value as usize as HANDLE
    }
}

fn wide(value: &str) -> io::Result<Vec<u16>> {
    let mut encoded: Vec<u16> = value.encode_utf16().collect();
    if encoded.is_empty() || encoded.contains(&0) {
        return Err(invalid("aegis-tun name rejected"));
    }
    encoded.push(0);
    Ok(encoded)
}

fn close_handle(handle: &mut HANDLE) {
    if handle.is_null() || *handle == INVALID_HANDLE_VALUE {
        *handle = ptr::null_mut();
        return;
    }
    unsafe { CloseHandle(*handle) };
    *handle = ptr::null_mut();
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "aegis-tun peer lost")
}

fn ring_io(error: RingError) -> io::Error {
    error.into_io()
}
