//! Userspace half of the aegis-tun shared-ring ABI, version 2.
//!
//! The layout is original. It is not the Wintun ring. The kernel half is
//! `drivers/windows/aegis-tun/src/ring_core.c`; both follow
//! `docs/platforms/windows/aegis-tun-ring.md`, and
//! `scripts/qa/b04/test_aegis_tun_ring_source.py` compares the constants.
//! This module has no Windows API so the ring tests run on Linux and macOS.
use std::{
    alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout},
    io,
    sync::atomic::{fence, AtomicU32, AtomicU64, Ordering},
};

pub const MAGIC: u32 = 0x3147_4541;
pub const ABI_VERSION: u32 = 2;
pub const HEADER_BYTES: u32 = 256;
pub const MIN_CAPACITY: u32 = 0x1_0000;
pub const MAX_CAPACITY: u32 = 0x100_0000;
pub const DEFAULT_CAPACITY: u32 = 0x20_0000;
pub const STATE_RUNNING: u32 = 1;
pub const STATE_STOPPED: u32 = 2;
pub const KIND_DATA: u32 = 1;
pub const KIND_PAD: u32 = 2;
pub const IOCTL_CREATE: u32 = ctl_code(0x800);
pub const IOCTL_DELETE: u32 = ctl_code(0x801);
pub const IOCTL_EXCHANGE: u32 = ctl_code(0x802);

const OFF_MAGIC: usize = 0;
const OFF_ABI: usize = 4;
const OFF_HEADER: usize = 8;
const OFF_CAPACITY: usize = 12;
const OFF_MTU: usize = 16;
const OFF_STATE: usize = 20;
const OFF_SEND_HEAD: usize = 24;
const OFF_SEND_TAIL: usize = 28;
const OFF_RECV_HEAD: usize = 32;
const OFF_RECV_TAIL: usize = 36;
// Kernel-owned counters. Userspace documents the offsets and reads them in
// tests; it must not publish them.
#[allow(dead_code)]
const OFF_SEND_DROPPED: usize = 40;
#[allow(dead_code)]
const OFF_RECV_DROPPED: usize = 44;
// Kernel-owned: nonzero while the kernel send-ring consumer sleeps.
const OFF_SEND_WAITING: usize = 48;
// User-owned: nonzero while userspace sleeps on the recv event.
const OFF_RECV_WAITING: usize = 52;

/// `FILE_DEVICE_UNKNOWN`, `METHOD_BUFFERED`, and the handle must carry
/// `FILE_READ_DATA | FILE_WRITE_DATA` (access bits `3 << 14`).
pub const fn ctl_code(function: u32) -> u32 {
    (0x22 << 16) | (3 << 14) | (function << 2)
}

pub const fn mapping_len(capacity: u32) -> usize {
    HEADER_BYTES as usize + (capacity as usize) * 2
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateRequest {
    pub abi_version: u32,
    pub mtu: u32,
    pub capacity: u32,
    pub name_units: u32,
    pub name: [u16; 64],
    pub name_nul: u16,
    pub pad: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateResponse {
    pub abi_version: u32,
    pub mtu: u32,
    pub capacity: u32,
    pub pad: u32,
    pub luid: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExchangeResponse {
    pub abi_version: u32,
    pub mtu: u32,
    pub capacity: u32,
    pub header_bytes: u32,
    pub mapping_bytes: u32,
    pub pad: u32,
    pub section: u64,
    /// Auto-reset; the kernel signals it after publishing recv records while
    /// userspace has `recv_waiting` set. See [`RingSession::arm_recv_wait`].
    pub recv_event: u64,
    /// Manual-reset; signaled once the kernel side of the session is gone.
    pub peer_lost: u64,
    /// Auto-reset; userspace signals it when [`RingSession::send_wakeup_needed`].
    pub send_event: u64,
}

const _: () = assert!(HEADER_BYTES == 256);
const _: () = assert!(std::mem::size_of::<CreateRequest>() == 148);
const _: () = assert!(std::mem::align_of::<CreateRequest>() == 4);
const _: () = assert!(std::mem::size_of::<CreateResponse>() == 24);
const _: () = assert!(std::mem::size_of::<ExchangeResponse>() == 56);
const _: () = assert!(IOCTL_CREATE == 0x0022_E000);
const _: () = assert!(IOCTL_DELETE == 0x0022_E004);
const _: () = assert!(IOCTL_EXCHANGE == 0x0022_E008);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdapterGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingError {
    Full,
    Stopped,
    Corrupt,
    Rejected,
}

impl RingError {
    /// How a failed `write_send` reaches the packet engine. A packet the ring
    /// refuses (full ring, or length outside `20..=MTU`) is a drop, reported
    /// as `WouldBlock`, which the engine counts; a stopped or corrupt ring
    /// still ends the tunnel.
    pub fn into_send_io(self) -> io::Error {
        match self {
            Self::Full => io::Error::new(
                io::ErrorKind::WouldBlock,
                "aegis-tun ring is full; packet dropped",
            ),
            Self::Rejected => io::Error::new(
                io::ErrorKind::WouldBlock,
                "aegis-tun packet length is outside 20..=MTU; packet dropped",
            ),
            other => other.into_io(),
        }
    }

    pub fn into_io(self) -> io::Error {
        let (kind, message) = match self {
            Self::Full => (io::ErrorKind::WouldBlock, "aegis-tun ring is full"),
            Self::Stopped => (io::ErrorKind::BrokenPipe, "aegis-tun ring is stopped"),
            Self::Corrupt => (io::ErrorKind::InvalidData, "aegis-tun ring is corrupt"),
            Self::Rejected => (
                io::ErrorKind::InvalidInput,
                "aegis-tun ring rejected the packet",
            ),
        };
        io::Error::new(kind, message)
    }
}

pub struct RingSession {
    ptr: *mut u8,
    capacity: u32,
    mtu: u32,
    owned: Option<Layout>,
}

impl RingSession {
    pub fn create(capacity: u32, mtu: u32) -> Result<Self, RingError> {
        if !valid_capacity(capacity) || !valid_mtu(mtu) {
            return Err(RingError::Rejected);
        }
        let layout =
            Layout::from_size_align(mapping_len(capacity), 8).map_err(|_| RingError::Rejected)?;
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            handle_alloc_error(layout);
        }
        let session = Self {
            ptr,
            capacity,
            mtu,
            owned: Some(layout),
        };
        session.write_word(OFF_MAGIC, MAGIC);
        session.write_word(OFF_ABI, ABI_VERSION);
        session.write_word(OFF_HEADER, HEADER_BYTES);
        session.write_word(OFF_CAPACITY, capacity);
        session.write_word(OFF_MTU, mtu);
        session.store(OFF_STATE, STATE_RUNNING);
        Ok(session)
    }

    /// Bind a session to an existing mapping shared with the kernel driver.
    ///
    /// # Safety
    ///
    /// `ptr` must point to `len` readable and writable bytes that stay mapped
    /// and 8-aligned for the whole life of the session. The kernel peer writes
    /// the mapping concurrently; this module touches it only through atomic
    /// 32- and 64-bit accesses, so those writes are not data races. The
    /// session does not unmap it.
    pub unsafe fn bind(ptr: *mut u8, len: usize) -> Result<Self, RingError> {
        if ptr.is_null() || !(ptr as usize).is_multiple_of(8) || len < HEADER_BYTES as usize {
            return Err(RingError::Rejected);
        }
        let session = Self {
            ptr,
            capacity: 0,
            mtu: 0,
            owned: None,
        };
        if session.read_word(OFF_MAGIC) != MAGIC
            || session.read_word(OFF_ABI) != ABI_VERSION
            || session.read_word(OFF_HEADER) != HEADER_BYTES
        {
            return Err(RingError::Corrupt);
        }
        let capacity = session.read_word(OFF_CAPACITY);
        let mtu = session.read_word(OFF_MTU);
        if !valid_capacity(capacity) || !valid_mtu(mtu) || len != mapping_len(capacity) {
            return Err(RingError::Rejected);
        }
        if session.load(OFF_STATE) != STATE_RUNNING {
            return Err(RingError::Stopped);
        }
        Ok(Self {
            ptr,
            capacity,
            mtu,
            owned: None,
        })
    }

    pub fn write_send(&self, packet: &[u8]) -> Result<(), RingError> {
        self.produce(true, packet)
    }

    pub fn read_recv(&self) -> Result<Option<Vec<u8>>, RingError> {
        self.consume(false)
    }

    pub fn write_recv(&self, packet: &[u8]) -> Result<(), RingError> {
        self.produce(false, packet)
    }

    pub fn read_send(&self) -> Result<Option<Vec<u8>>, RingError> {
        self.consume(true)
    }

    pub fn request_stop(&self) {
        self.store(OFF_STATE, STATE_STOPPED);
    }

    /// True when the kernel consumer is asleep and must be woken through the
    /// send event. Call after a successful [`Self::write_send`]. The kernel
    /// sets the flag, issues a full fence, then rechecks `send_head`; the
    /// fence here pairs with it so a published packet is never missed.
    pub fn send_wakeup_needed(&self) -> bool {
        fence(Ordering::SeqCst);
        self.load(OFF_SEND_WAITING) != 0
    }

    /// Prepare to sleep on the recv event. Returns `true` when a record (or
    /// the stop state) is already visible, in which case the caller must not
    /// sleep. Otherwise the caller waits on the event and then calls
    /// [`Self::disarm_recv_wait`]. The kernel publishes `recv_head`, issues
    /// a full fence and signals only if this flag is set, so with the fence
    /// below one side always sees the other's store.
    pub fn arm_recv_wait(&self) -> bool {
        self.store(OFF_RECV_WAITING, 1);
        fence(Ordering::SeqCst);
        let ready = self.load(OFF_RECV_HEAD) != self.load(OFF_RECV_TAIL)
            || self.load(OFF_STATE) != STATE_RUNNING;
        if ready {
            self.store(OFF_RECV_WAITING, 0);
        }
        ready
    }

    pub fn disarm_recv_wait(&self) {
        self.store(OFF_RECV_WAITING, 0);
    }

    pub fn capacity(&self) -> u32 {
        self.capacity
    }

    pub fn mtu(&self) -> u32 {
        self.mtu
    }

    fn produce(&self, send: bool, packet: &[u8]) -> Result<(), RingError> {
        self.check_header()?;
        if self.load(OFF_STATE) != STATE_RUNNING {
            return Err(RingError::Stopped);
        }
        let len = u32::try_from(packet.len()).map_err(|_| RingError::Rejected)?;
        if !(20..=self.mtu).contains(&len) {
            return Err(RingError::Rejected);
        }
        let record = align8(8 + len).ok_or(RingError::Rejected)?;
        let (head_off, tail_off) = cursors(send);
        let head = self.load(head_off);
        let tail = self.load(tail_off);
        if !head.is_multiple_of(8) || !tail.is_multiple_of(8) {
            return Err(RingError::Corrupt);
        }
        let used = head.wrapping_sub(tail);
        if used > self.capacity {
            return Err(RingError::Corrupt);
        }
        let free = self.capacity - used;
        let pos = head % self.capacity;
        let remaining = self.capacity - pos;
        let (advance, write_at) = if remaining < record {
            if remaining < 8 || !remaining.is_multiple_of(8) || free < remaining + record {
                return Err(RingError::Full);
            }
            (remaining + record, 0)
        } else if free < record {
            return Err(RingError::Full); // FULL_REFUSAL
        } else {
            (record, pos)
        };
        if self.load(OFF_STATE) != STATE_RUNNING {
            return Err(RingError::Stopped);
        }
        if remaining < record {
            self.write_pad(send, pos, remaining);
        }
        self.write_data(send, write_at, packet, record);
        if self.load(OFF_STATE) != STATE_RUNNING {
            return Err(RingError::Stopped);
        }
        self.store(head_off, head.wrapping_add(advance));
        Ok(())
    }

    fn consume(&self, send: bool) -> Result<Option<Vec<u8>>, RingError> {
        self.check_header()?;
        let (head_off, tail_off) = cursors(send);
        let tail = self.load(tail_off);
        let mut head = self.load(head_off);
        if !head.is_multiple_of(8) || !tail.is_multiple_of(8) {
            return Err(RingError::Corrupt);
        }
        let mut used = head.wrapping_sub(tail);
        if used > self.capacity {
            return Err(RingError::Corrupt);
        }
        if used == 0 {
            if self.load(OFF_STATE) != STATE_STOPPED {
                return Ok(None);
            }
            head = self.load(head_off);
            if !head.is_multiple_of(8) {
                return Err(RingError::Corrupt);
            }
            used = head.wrapping_sub(tail);
            if used > self.capacity {
                return Err(RingError::Corrupt);
            }
            if used == 0 {
                return Err(RingError::Stopped);
            }
        }
        let mut pos = tail % self.capacity;
        let mut advanced = 0u32;
        // Each record word is loaded once; only the local copies are used.
        let mut kind = self.read_word(self.data_off(send, pos));
        let mut len = self.read_word(self.data_off(send, pos) + 4);
        if kind == KIND_PAD {
            let pad = len;
            let end = pos.checked_add(pad).ok_or(RingError::Corrupt)?;
            if pad < 8 || !pad.is_multiple_of(8) || end != self.capacity || pad >= used {
                return Err(RingError::Corrupt);
            }
            pos = 0;
            advanced = pad;
            kind = self.read_word(self.data_off(send, 0));
            len = self.read_word(self.data_off(send, 0) + 4);
        }
        if kind != KIND_DATA || !(20..=self.mtu).contains(&len) {
            return Err(RingError::Corrupt);
        }
        let record = align8(8 + len).ok_or(RingError::Corrupt)?;
        let total = advanced.checked_add(record).ok_or(RingError::Corrupt)?;
        if total > used || pos.checked_add(record).ok_or(RingError::Corrupt)? > self.capacity {
            return Err(RingError::Corrupt);
        }
        let packet = self.copy_from_ring(self.data_off(send, pos) + 8, len as usize);
        self.store(tail_off, tail.wrapping_add(total));
        Ok(Some(packet))
    }

    fn write_pad(&self, send: bool, pos: u32, length: u32) {
        let off = self.data_off(send, pos);
        self.write_word(off, KIND_PAD);
        self.write_word(off + 4, length);
        self.zero_ring(off + 8, (length - 8) as usize);
    }

    fn write_data(&self, send: bool, pos: u32, packet: &[u8], record: u32) {
        let off = self.data_off(send, pos);
        self.write_word(off, KIND_DATA);
        self.write_word(off + 4, packet.len() as u32);
        self.copy_into_ring(off + 8, packet, record as usize - 8);
    }

    /// Reads `len` bytes at the 8-aligned `offset` as whole 64-bit words. The
    /// last word stays inside the record, whose slack the producer zeroes.
    fn copy_from_ring(&self, offset: usize, len: usize) -> Vec<u8> {
        let words = len.div_ceil(8);
        let mut packet = Vec::with_capacity(words * 8);
        for index in 0..words {
            packet.extend_from_slice(&self.read_u64(offset + index * 8).to_ne_bytes());
        }
        packet.truncate(len);
        packet
    }

    /// Writes `packet` at the 8-aligned `offset` and zero-fills up to `span`
    /// bytes (a multiple of 8), so no stale byte is left in the record.
    fn copy_into_ring(&self, offset: usize, packet: &[u8], span: usize) {
        for start in (0..span).step_by(8) {
            let mut word = [0u8; 8];
            if start < packet.len() {
                let end = (start + 8).min(packet.len());
                word[..end - start].copy_from_slice(&packet[start..end]);
            }
            self.write_u64(offset + start, u64::from_ne_bytes(word));
        }
    }

    fn zero_ring(&self, offset: usize, bytes: usize) {
        for start in (0..bytes).step_by(8) {
            self.write_u64(offset + start, 0);
        }
    }

    fn check_header(&self) -> Result<(), RingError> {
        if self.read_word(OFF_MAGIC) != MAGIC
            || self.read_word(OFF_ABI) != ABI_VERSION
            || self.read_word(OFF_HEADER) != HEADER_BYTES
            || self.read_word(OFF_CAPACITY) != self.capacity
            || self.read_word(OFF_MTU) != self.mtu
        {
            return Err(RingError::Corrupt);
        }
        let state = self.load(OFF_STATE);
        if state != STATE_RUNNING && state != STATE_STOPPED {
            return Err(RingError::Corrupt);
        }
        Ok(())
    }

    fn data_off(&self, send: bool, pos: u32) -> usize {
        HEADER_BYTES as usize + if send { 0 } else { self.capacity as usize } + pos as usize
    }

    fn load(&self, offset: usize) -> u32 {
        unsafe { (*(self.ptr.add(offset) as *const AtomicU32)).load(Ordering::Acquire) }
    }

    fn store(&self, offset: usize, value: u32) {
        unsafe { (*(self.ptr.add(offset) as *const AtomicU32)).store(value, Ordering::Release) }
    }

    // Every access to the shared mapping is atomic: the kernel peer may write
    // any byte at any time, and a hostile or buggy value must be a wrong
    // number here, never undefined behaviour.
    fn read_word(&self, offset: usize) -> u32 {
        unsafe { (*(self.ptr.add(offset) as *const AtomicU32)).load(Ordering::Relaxed) }
    }

    fn write_word(&self, offset: usize, value: u32) {
        unsafe { (*(self.ptr.add(offset) as *const AtomicU32)).store(value, Ordering::Relaxed) }
    }

    fn read_u64(&self, offset: usize) -> u64 {
        unsafe { (*(self.ptr.add(offset) as *const AtomicU64)).load(Ordering::Relaxed) }
    }

    fn write_u64(&self, offset: usize, value: u64) {
        unsafe { (*(self.ptr.add(offset) as *const AtomicU64)).store(value, Ordering::Relaxed) }
    }
}

/// Kernel-side halves of the wakeup protocol, for the tests that play the
/// driver (`drivers/windows/aegis-tun/src/ring_core.c` is the real one).
#[cfg(test)]
impl RingSession {
    fn kernel_arm_send_wait(&self) -> bool {
        self.store(OFF_SEND_WAITING, 1);
        fence(Ordering::SeqCst);
        let ready = self.load(OFF_SEND_HEAD) != self.load(OFF_SEND_TAIL);
        if ready {
            self.store(OFF_SEND_WAITING, 0);
        }
        ready
    }

    fn kernel_disarm_send_wait(&self) {
        self.store(OFF_SEND_WAITING, 0);
    }

    fn kernel_recv_wakeup_needed(&self) -> bool {
        fence(Ordering::SeqCst);
        self.load(OFF_RECV_WAITING) != 0
    }
}

impl Drop for RingSession {
    fn drop(&mut self) {
        if let Some(layout) = self.owned.take() {
            unsafe { dealloc(self.ptr, layout) }
        }
        self.ptr = std::ptr::null_mut();
    }
}

fn cursors(send: bool) -> (usize, usize) {
    if send {
        (OFF_SEND_HEAD, OFF_SEND_TAIL)
    } else {
        (OFF_RECV_HEAD, OFF_RECV_TAIL)
    }
}

fn valid_capacity(capacity: u32) -> bool {
    (MIN_CAPACITY..=MAX_CAPACITY).contains(&capacity) && capacity.is_power_of_two()
}

fn valid_mtu(mtu: u32) -> bool {
    (1280..=1500).contains(&mtu)
}

fn align8(value: u32) -> Option<u32> {
    value.checked_add(7).map(|sum| sum & !7)
}

pub fn create_request(name: &str, mtu: u32, capacity: u32) -> Result<CreateRequest, RingError> {
    if !valid_mtu(mtu) || !(capacity == 0 || valid_capacity(capacity)) {
        return Err(RingError::Rejected);
    }
    let units: Vec<u16> = name.encode_utf16().collect();
    if units.is_empty() || units.len() > 64 || units.contains(&0) {
        return Err(RingError::Rejected);
    }
    let mut encoded = [0u16; 64];
    encoded[..units.len()].copy_from_slice(&units);
    Ok(CreateRequest {
        abi_version: ABI_VERSION,
        mtu,
        capacity,
        name_units: units.len() as u32,
        name: encoded,
        name_nul: 0,
        pad: 0,
    })
}

pub fn stable_adapter_guid(name: &str) -> AdapterGuid {
    const NAMESPACE: [u8; 16] = [
        0xa2, 0x45, 0xc7, 0x57, 0x9f, 0x98, 0x4e, 0x55, 0x8d, 0xc1, 0xc0, 0x41, 0xb7, 0x81, 0x81,
        0x57,
    ];
    let mut material = Vec::with_capacity(NAMESPACE.len() + name.len());
    material.extend_from_slice(&NAMESPACE);
    material.extend_from_slice(name.as_bytes());
    let mut bytes = sha1(&material);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    AdapterGuid {
        data1: u32::from_be_bytes(bytes[0..4].try_into().expect("sha1 prefix")),
        data2: u16::from_be_bytes(bytes[4..6].try_into().expect("sha1 prefix")),
        data3: u16::from_be_bytes(bytes[6..8].try_into().expect("sha1 prefix")),
        data4: bytes[8..16].try_into().expect("sha1 prefix"),
    }
}

pub fn instance_id(guid: &AdapterGuid) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7]
    )
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;
    let bit_len = (data.len() as u64).saturating_mul(8);
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.chunks_exact(64) {
        let mut words = [0u32; 80];
        for (index, block) in chunk.chunks_exact(4).enumerate() {
            words[index] = u32::from_be_bytes(block.try_into().expect("sha1 word"));
        }
        for index in 16..80 {
            words[index] =
                (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                    .rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (index, word) in words.iter().copied().enumerate() {
            let (f, k) = match index {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = next;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }
    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> RingSession {
        RingSession::create(MIN_CAPACITY, 1280).unwrap()
    }

    fn packet(len: usize, mark: u8) -> Vec<u8> {
        let mut bytes = vec![mark; len];
        bytes[0] = mark;
        if len > 1 {
            bytes[1] = len as u8;
        }
        bytes
    }

    #[test]
    fn sha1_and_adapter_guid_match_the_stable_name() {
        assert_eq!(
            hex::encode(sha1(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex::encode(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        let guid = stable_adapter_guid("AEGIS");
        assert_eq!(guid.data1, 0x686f_a4ce);
        assert_eq!(guid.data2, 0xd968);
        assert_eq!(guid.data3, 0x5961);
        assert_eq!(guid.data4, [0x92, 0x6a, 0xaa, 0x15, 0x90, 0x1e, 0xe2, 0xd0]);
        assert_eq!(instance_id(&guid), "686FA4CE-D968-5961-926A-AA15901EE2D0");
        assert_ne!(guid.data1, stable_adapter_guid("AEGIS-other").data1);
        let request = create_request("AEGIS", 1280, DEFAULT_CAPACITY).unwrap();
        assert_eq!(request.name_units, 5);
        assert_eq!(request.name_nul, 0);
        assert!(create_request("AEGIS", 1280, 0).is_ok());
        assert!(create_request("", 1280, DEFAULT_CAPACITY).is_err());
        assert!(create_request("AEGIS", 1279, DEFAULT_CAPACITY).is_err());
    }

    #[test]
    fn packets_keep_order_on_both_rings() {
        let ring = session();
        for mark in [1u8, 2, 3] {
            ring.write_send(&packet(20, mark)).unwrap();
            ring.write_recv(&packet(20, mark + 10)).unwrap();
        }
        for mark in [1u8, 2, 3] {
            assert_eq!(ring.read_send().unwrap().unwrap(), packet(20, mark));
            assert_eq!(ring.read_recv().unwrap().unwrap(), packet(20, mark + 10));
        }
        assert!(ring.read_send().unwrap().is_none());
        assert!(ring.read_recv().unwrap().is_none());
        assert_eq!(ring.read_word(OFF_SEND_DROPPED), 0);
        assert_eq!(ring.read_word(OFF_RECV_DROPPED), 0);
    }

    #[test]
    fn full_ring_refuses_another_packet_without_moving_cursors() {
        let ring = session();
        let record = 32u32;
        let count = MIN_CAPACITY / record;
        for index in 0..count {
            ring.write_send(&packet(20, (index % 251) as u8)).unwrap();
        }
        let head = ring.load(OFF_SEND_HEAD);
        let tail = ring.load(OFF_SEND_TAIL);
        assert_eq!(head.wrapping_sub(tail), MIN_CAPACITY);
        assert_eq!(ring.write_send(&packet(20, 9)), Err(RingError::Full));
        assert_eq!(ring.load(OFF_SEND_HEAD), head);
        assert_eq!(ring.load(OFF_SEND_TAIL), tail);
    }

    #[test]
    fn wrap_uses_one_pad_and_preserves_order() {
        let ring = session();
        let record = 40u32;
        let count = MIN_CAPACITY / record;
        assert_eq!(count * record, MIN_CAPACITY - 16);
        for index in 0..count {
            ring.write_send(&packet(25, (index % 251) as u8)).unwrap();
        }
        assert_eq!(ring.write_send(&packet(25, 7)), Err(RingError::Full));
        assert_eq!(ring.read_send().unwrap().unwrap(), packet(25, 0));
        ring.write_send(&packet(25, 7)).unwrap();
        for index in 1..count {
            assert_eq!(
                ring.read_send().unwrap().unwrap(),
                packet(25, (index % 251) as u8)
            );
        }
        assert_eq!(ring.read_send().unwrap().unwrap(), packet(25, 7));
        assert!(ring.read_send().unwrap().is_none());
    }

    #[test]
    fn corrupt_indexes_do_not_advance() {
        let ring = session();
        ring.write_recv(&packet(20, 4)).unwrap();
        let tail = ring.load(OFF_RECV_TAIL);
        unsafe {
            let kind = ring.ptr.add(ring.data_off(false, 0)) as *const AtomicU32;
            (*kind).store(99, Ordering::Release);
        }
        assert_eq!(ring.read_recv(), Err(RingError::Corrupt));
        assert_eq!(ring.load(OFF_RECV_TAIL), tail);
        unsafe {
            let kind = ring.ptr.add(ring.data_off(false, 0)) as *const AtomicU32;
            (*kind).store(KIND_DATA, Ordering::Release);
        }
        assert_eq!(ring.read_recv().unwrap().unwrap(), packet(20, 4));

        ring.store(OFF_SEND_HEAD, 1);
        assert_eq!(ring.write_send(&packet(20, 1)), Err(RingError::Corrupt));
        assert_eq!(ring.load(OFF_SEND_HEAD), 1);
        ring.store(OFF_SEND_HEAD, 0);
        ring.store(OFF_SEND_TAIL, 8);
        assert_eq!(ring.write_send(&packet(20, 1)), Err(RingError::Corrupt));
        assert_eq!(ring.load(OFF_SEND_HEAD), 0);
        assert_eq!(ring.load(OFF_SEND_TAIL), 8);
    }

    #[test]
    fn abi_v2_layout_matches_the_kernel_core() {
        // Same bytes as recv_golden_layout in
        // drivers/windows/aegis-tun/tests/ring_core_test.c.
        assert_eq!(ABI_VERSION, 2);
        assert_eq!(OFF_SEND_WAITING, 48);
        assert_eq!(OFF_RECV_WAITING, 52);
        assert_eq!(std::mem::size_of::<ExchangeResponse>(), 56);
        assert_eq!(std::mem::offset_of!(ExchangeResponse, section), 24);
        assert_eq!(std::mem::offset_of!(ExchangeResponse, recv_event), 32);
        assert_eq!(std::mem::offset_of!(ExchangeResponse, peer_lost), 40);
        assert_eq!(std::mem::offset_of!(ExchangeResponse, send_event), 48);
        assert_eq!(std::mem::offset_of!(CreateResponse, luid), 16);
        let ring = session();
        assert_eq!(ring.read_word(OFF_ABI), 2);
        let mut sent = packet(25, 3);
        sent[0] = 0x45;
        ring.write_send(&sent).unwrap();
        let mut expected = [0u8; 40];
        expected[0] = 1;
        expected[4] = 25;
        expected[8..33].copy_from_slice(&sent);
        let bytes = unsafe { std::slice::from_raw_parts(ring.ptr.add(ring.data_off(true, 0)), 40) };
        assert_eq!(bytes, &expected[..]);
        assert_eq!(ring.load(OFF_SEND_HEAD), 40);
    }

    #[test]
    fn send_wakeup_follows_the_kernel_waiting_flag() {
        let ring = session();
        ring.write_send(&packet(20, 1)).unwrap();
        assert!(!ring.send_wakeup_needed());
        // The kernel worker arms the flag before it sleeps.
        ring.store(OFF_SEND_WAITING, 1);
        ring.write_send(&packet(20, 2)).unwrap();
        assert!(ring.send_wakeup_needed());
        ring.store(OFF_SEND_WAITING, 0);
        assert!(!ring.send_wakeup_needed());
    }

    #[test]
    fn recv_wait_protocol_never_sleeps_past_a_published_record() {
        let ring = session();
        // The kernel published before userspace armed: arming sees the record.
        ring.write_recv(&packet(20, 1)).unwrap();
        assert!(!ring.kernel_recv_wakeup_needed());
        assert!(ring.arm_recv_wait());
        assert_eq!(ring.load(OFF_RECV_WAITING), 0);
        ring.read_recv().unwrap().unwrap();
        // Userspace armed first: the kernel sees the flag after publishing.
        assert!(!ring.arm_recv_wait());
        ring.write_recv(&packet(20, 2)).unwrap();
        assert!(ring.kernel_recv_wakeup_needed());
        ring.disarm_recv_wait();
        assert!(!ring.kernel_recv_wakeup_needed());
        // A stopped ring is visible to a would-be sleeper.
        ring.read_recv().unwrap().unwrap();
        ring.request_stop();
        assert!(ring.arm_recv_wait());
    }

    #[test]
    fn send_doorbell_never_leaves_a_packet_behind_a_sleeping_kernel() {
        let ring = session();
        // Empty ring: the kernel may sleep, and the next send rings it.
        assert!(!ring.kernel_arm_send_wait());
        ring.write_send(&packet(20, 1)).unwrap();
        assert!(ring.send_wakeup_needed());
        ring.kernel_disarm_send_wait();
        ring.read_send().unwrap().unwrap();
        // Kernel awake: no doorbell, and arming sees the queued packet.
        ring.write_send(&packet(20, 2)).unwrap();
        assert!(!ring.send_wakeup_needed());
        assert!(ring.kernel_arm_send_wait());
        assert_eq!(ring.load(OFF_SEND_WAITING), 0);
    }

    #[test]
    fn stop_delivers_queued_packets_then_refuses() {
        let ring = session();
        ring.write_send(&packet(20, 5)).unwrap();
        ring.write_send(&packet(20, 6)).unwrap();
        ring.request_stop();
        assert_eq!(ring.write_send(&packet(20, 7)), Err(RingError::Stopped));
        assert_eq!(ring.read_send().unwrap().unwrap(), packet(20, 5));
        assert_eq!(ring.read_send().unwrap().unwrap(), packet(20, 6));
        assert_eq!(ring.read_send(), Err(RingError::Stopped));
        assert_eq!(ring.load(OFF_SEND_HEAD), 64);
    }

    #[test]
    fn send_errors_drop_one_packet_but_end_a_dead_ring() {
        // Review L4: a packet the ring refuses is a counted drop for the
        // engine (WouldBlock), never a reason to stop the tunnel.
        assert_eq!(
            RingError::Full.into_send_io().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            RingError::Rejected.into_send_io().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            RingError::Stopped.into_send_io().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            RingError::Corrupt.into_send_io().kind(),
            io::ErrorKind::InvalidData
        );
        let ring = session();
        let error = ring.write_send(&[0x45; 1281]).unwrap_err();
        assert_eq!(error.into_send_io().kind(), io::ErrorKind::WouldBlock);
        ring.write_send(&packet(20, 1)).unwrap();
        assert_eq!(ring.read_send().unwrap().unwrap(), packet(20, 1));
    }

    #[test]
    fn bind_accepts_only_a_well_formed_running_mapping() {
        let ring = session();
        let len = mapping_len(MIN_CAPACITY);
        let bound = unsafe { RingSession::bind(ring.ptr, len) }.unwrap();
        assert_eq!((bound.capacity(), bound.mtu()), (MIN_CAPACITY, 1280));
        drop(bound);
        unsafe {
            assert_eq!(
                RingSession::bind(std::ptr::null_mut(), len).err(),
                Some(RingError::Rejected)
            );
            assert_eq!(
                RingSession::bind(ring.ptr.add(4), len).err(),
                Some(RingError::Rejected)
            );
            assert_eq!(
                RingSession::bind(ring.ptr, len - 8).err(),
                Some(RingError::Rejected)
            );
        }
        for (offset, value, expected) in [
            (OFF_MAGIC, 0, RingError::Corrupt),
            (OFF_ABI, 1, RingError::Corrupt),
            (OFF_HEADER, 128, RingError::Corrupt),
            (OFF_CAPACITY, MIN_CAPACITY + 8, RingError::Rejected),
            (OFF_MTU, 1501, RingError::Rejected),
            (OFF_STATE, STATE_STOPPED, RingError::Stopped),
        ] {
            let ring = session();
            ring.write_word(offset, value);
            let result = unsafe { RingSession::bind(ring.ptr, len) };
            assert_eq!(result.err(), Some(expected), "offset {offset}");
        }
    }

    #[test]
    fn header_corruption_stops_both_directions_before_cursors_move() {
        for (offset, value) in [
            (OFF_MAGIC, 0),
            (OFF_ABI, 3),
            (OFF_HEADER, 0),
            (OFF_CAPACITY, MAX_CAPACITY),
            (OFF_MTU, 1500),
            (OFF_STATE, 7),
        ] {
            let ring = session();
            ring.write_recv(&packet(20, 1)).unwrap();
            ring.write_word(offset, value);
            let cursors = [OFF_SEND_HEAD, OFF_SEND_TAIL, OFF_RECV_HEAD, OFF_RECV_TAIL]
                .map(|cursor| ring.load(cursor));
            assert_eq!(ring.write_send(&packet(20, 2)), Err(RingError::Corrupt));
            assert_eq!(ring.read_recv(), Err(RingError::Corrupt));
            let after = [OFF_SEND_HEAD, OFF_SEND_TAIL, OFF_RECV_HEAD, OFF_RECV_TAIL]
                .map(|cursor| ring.load(cursor));
            assert_eq!(cursors, after, "offset {offset}");
        }
    }

    #[test]
    fn aligned_distance_beyond_capacity_is_corrupt() {
        let ring = session();
        ring.store(OFF_RECV_HEAD, MIN_CAPACITY + 8);
        assert_eq!(ring.read_recv(), Err(RingError::Corrupt));
        ring.store(OFF_SEND_TAIL, 0u32.wrapping_sub(MIN_CAPACITY + 8));
        assert_eq!(ring.write_send(&packet(20, 1)), Err(RingError::Corrupt));
        assert_eq!(ring.load(OFF_SEND_HEAD), 0);
    }

    #[test]
    fn out_of_range_packets_are_rejected_without_moving_cursors() {
        let ring = session();
        for len in [0, 19, 1281, 1500, 65_535] {
            assert_eq!(ring.write_send(&vec![0x45; len]), Err(RingError::Rejected));
        }
        assert_eq!(ring.load(OFF_SEND_HEAD), 0);
        ring.write_send(&packet(1280, 9)).unwrap();
        assert_eq!(ring.read_send().unwrap().unwrap(), packet(1280, 9));
    }

    #[test]
    fn u32_cursor_wrap_keeps_order_through_pads() {
        let ring = session();
        let start = u32::MAX - 4095;
        for cursor in [OFF_SEND_HEAD, OFF_SEND_TAIL, OFF_RECV_HEAD, OFF_RECV_TAIL] {
            ring.store(cursor, start);
        }
        let mut sent = 0u32;
        let mut read = 0u32;
        while read < 4_000 {
            while sent < 4_000 {
                let len = 20 + (sent * 37 % 1200) as usize;
                let payload = packet(len, sent as u8);
                match ring.write_send(&payload) {
                    Ok(()) => ring.write_recv(&payload).unwrap(),
                    Err(RingError::Full) => break,
                    Err(error) => panic!("{error:?}"),
                }
                sent += 1;
            }
            let expected = packet(20 + (read * 37 % 1200) as usize, read as u8);
            assert_eq!(ring.read_send().unwrap().unwrap(), expected);
            assert_eq!(ring.read_recv().unwrap().unwrap(), expected);
            read += 1;
        }
        assert!(
            ring.load(OFF_SEND_HEAD) < start,
            "the cursor wrapped past zero"
        );
        assert_eq!(ring.read_send().unwrap(), None);
    }

    /// Shares one mapping between a "user" and a "kernel" thread, as the
    /// driver does. Every access in `RingSession` is atomic.
    struct Shared(RingSession);
    unsafe impl Send for Shared {}
    unsafe impl Sync for Shared {}

    /// An auto-reset event, like the Windows ones in the ABI.
    struct AutoResetEvent {
        set: std::sync::Mutex<bool>,
        cond: std::sync::Condvar,
    }

    impl AutoResetEvent {
        fn new() -> Self {
            Self {
                set: std::sync::Mutex::new(false),
                cond: std::sync::Condvar::new(),
            }
        }

        fn signal(&self) {
            *self.set.lock().unwrap() = true;
            self.cond.notify_one();
        }

        /// True when signaled; false on timeout. Consumes the signal.
        fn wait(&self, timeout: std::time::Duration) -> bool {
            let guard = self.set.lock().unwrap();
            let (mut guard, _) = self
                .cond
                .wait_timeout_while(guard, timeout, |set| !*set)
                .unwrap();
            std::mem::take(&mut *guard)
        }
    }

    const RACE_PACKETS: u32 = 20_000;
    const RACE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

    fn race_packet(index: u32) -> Vec<u8> {
        let len = 20 + (index * 7 % 200) as usize;
        (0..len)
            .map(|i| (index as usize * 31 + i * 7) as u8)
            .collect()
    }

    /// Every fourth packet the producer waits until the consumer took it, so
    /// a lost wakeup becomes a timed-out wait instead of extra latency.
    fn handoff(received: &AtomicU32, failed: &std::sync::atomic::AtomicBool, sent: u32) {
        if sent.is_multiple_of(4) {
            while received.load(Ordering::Acquire) < sent && !failed.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
        }
    }

    #[test]
    fn send_doorbell_loses_no_wakeup_between_threads() {
        use std::sync::{atomic::AtomicBool, Arc};
        let ring = Arc::new(Shared(session()));
        let event = Arc::new(AutoResetEvent::new());
        let received = Arc::new(AtomicU32::new(0));
        let failed = Arc::new(AtomicBool::new(false));
        let kernel = {
            let (ring, event, received, failed) = (
                ring.clone(),
                event.clone(),
                received.clone(),
                failed.clone(),
            );
            std::thread::spawn(move || {
                let mut lost = 0u32;
                while received.load(Ordering::Acquire) < RACE_PACKETS {
                    match ring.0.read_send() {
                        Ok(Some(packet)) => {
                            let index = received.load(Ordering::Relaxed);
                            if packet != race_packet(index) {
                                failed.store(true, Ordering::Release);
                            }
                            received.fetch_add(1, Ordering::Release);
                        }
                        Ok(None) => {
                            if ring.0.kernel_arm_send_wait() {
                                continue;
                            }
                            if !event.wait(RACE_WAIT) {
                                lost += 1;
                            }
                            ring.0.kernel_disarm_send_wait();
                        }
                        Err(_) => {
                            failed.store(true, Ordering::Release);
                            break;
                        }
                    }
                }
                lost
            })
        };
        for index in 0..RACE_PACKETS {
            let packet = race_packet(index);
            loop {
                match ring.0.write_send(&packet) {
                    Ok(()) => break,
                    Err(RingError::Full) => std::thread::yield_now(),
                    Err(error) => panic!("{error:?}"),
                }
            }
            if ring.0.send_wakeup_needed() {
                event.signal();
            }
            handoff(&received, &failed, index + 1);
        }
        assert_eq!(kernel.join().unwrap(), 0, "lost wakeups");
        assert!(!failed.load(Ordering::Acquire));
        assert_eq!(received.load(Ordering::Acquire), RACE_PACKETS);
    }

    #[test]
    fn recv_event_loses_no_wakeup_between_threads() {
        use std::sync::{atomic::AtomicBool, Arc};
        let ring = Arc::new(Shared(session()));
        let event = Arc::new(AutoResetEvent::new());
        let received = Arc::new(AtomicU32::new(0));
        let failed = Arc::new(AtomicBool::new(false));
        let kernel = {
            let (ring, event, received, failed) = (
                ring.clone(),
                event.clone(),
                received.clone(),
                failed.clone(),
            );
            std::thread::spawn(move || {
                for index in 0..RACE_PACKETS {
                    let packet = race_packet(index);
                    loop {
                        match ring.0.write_recv(&packet) {
                            Ok(()) => break,
                            Err(RingError::Full) => std::thread::yield_now(),
                            Err(_) => {
                                failed.store(true, Ordering::Release);
                                return;
                            }
                        }
                    }
                    if ring.0.kernel_recv_wakeup_needed() {
                        event.signal();
                    }
                    handoff(&received, &failed, index + 1);
                }
            })
        };
        let mut lost = 0u32;
        while received.load(Ordering::Acquire) < RACE_PACKETS && !failed.load(Ordering::Acquire) {
            match ring.0.read_recv().unwrap() {
                Some(packet) => {
                    let index = received.load(Ordering::Relaxed);
                    if packet != race_packet(index) {
                        failed.store(true, Ordering::Release);
                    }
                    received.fetch_add(1, Ordering::Release);
                }
                None => {
                    if ring.0.arm_recv_wait() {
                        continue;
                    }
                    if !event.wait(RACE_WAIT) {
                        lost += 1;
                    }
                    ring.0.disarm_recv_wait();
                }
            }
        }
        kernel.join().unwrap();
        assert_eq!(lost, 0, "lost wakeups");
        assert!(!failed.load(Ordering::Acquire));
        assert_eq!(received.load(Ordering::Acquire), RACE_PACKETS);
    }
}
