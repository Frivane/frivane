//! Compare compiled Rust layouts with the real C codec; no copied wire structs.
#[allow(dead_code)]
#[path = "../../../../aegis-core/src/aegis_tun_ring.rs"]
mod ring;
use ring::{CreateRequest, CreateResponse, ExchangeResponse};
use std::mem::{align_of, offset_of, size_of};

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args[1] == "request" {
        let request = ring::create_request("AEGIS", 1280, ring::MIN_CAPACITY).unwrap();
        // repr(C), all fields initialized, no implicit padding (148 bytes).
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&request as *const CreateRequest).cast::<u8>(),
                size_of::<CreateRequest>(),
            )
        };
        std::fs::write(&args[2], bytes).unwrap();
        return;
    }
    let bytes = std::fs::read(&args[2]).unwrap();
    assert_eq!(
        bytes.len(),
        size_of::<CreateResponse>() + size_of::<ExchangeResponse>()
    );
    let (create, exchange) = bytes.split_at(size_of::<CreateResponse>());
    for (offset, expected) in [
        (offset_of!(CreateResponse, abi_version), ring::ABI_VERSION),
        (offset_of!(CreateResponse, mtu), 1280),
        (offset_of!(CreateResponse, capacity), ring::MIN_CAPACITY),
        (offset_of!(CreateResponse, pad), 0),
    ] {
        assert_eq!(u32_at(create, offset), expected);
    }
    assert_eq!(
        u64_at(create, offset_of!(CreateResponse, luid)),
        0x1122334455667788
    );
    for (offset, expected) in [
        (offset_of!(ExchangeResponse, abi_version), ring::ABI_VERSION),
        (offset_of!(ExchangeResponse, mtu), 1280),
        (offset_of!(ExchangeResponse, capacity), ring::MIN_CAPACITY),
        (
            offset_of!(ExchangeResponse, header_bytes),
            ring::HEADER_BYTES,
        ),
        (
            offset_of!(ExchangeResponse, mapping_bytes),
            ring::mapping_len(ring::MIN_CAPACITY) as u32,
        ),
        (offset_of!(ExchangeResponse, pad), 0),
    ] {
        assert_eq!(u32_at(exchange, offset), expected);
    }
    for (offset, expected) in [
        (offset_of!(ExchangeResponse, section), 0x1122334455667788),
        (offset_of!(ExchangeResponse, recv_event), 0x2233445566778899),
        (offset_of!(ExchangeResponse, peer_lost), 0x33445566778899aa),
        (offset_of!(ExchangeResponse, send_event), 0x445566778899aabb),
    ] {
        assert_eq!(u64_at(exchange, offset), expected);
    }
    let layout = std::fs::read_to_string(&args[3]).unwrap();
    assert_eq!(
        layout,
        format!(
            "request {} {} {} {} {} {} {}\n",
            size_of::<CreateRequest>(),
            align_of::<CreateRequest>(),
            offset_of!(CreateRequest, abi_version),
            offset_of!(CreateRequest, mtu),
            offset_of!(CreateRequest, capacity),
            offset_of!(CreateRequest, name_units),
            offset_of!(CreateRequest, name)
        )
    );
    assert_eq!(offset_of!(CreateRequest, name_nul), 144);
    assert_eq!(offset_of!(CreateRequest, pad), 146);
    println!("ABI C/Rust: размеры, все поля запросов и ответов совпали");
}
