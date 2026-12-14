use super::test_support::*;
use super::{sign, verify, Error, MAX_DOCUMENT_BYTES, MAX_ENTRIES};
use crate::owner_center::DAY_SECS;

#[test]
fn signed_list_round_trips_and_keeps_exact_bytes() {
    let center = owner();
    let list = basic(&center, 3);
    let bytes = signed(&center, &list);
    let verified = verify(&bytes, &center.public().unwrap()).unwrap();
    assert_eq!(verified.list(), &list);
    assert_eq!(verified.bytes(), bytes.as_slice());
}

#[test]
fn any_change_after_signing_breaks_the_signature() {
    let center = owner();
    let public = center.public().unwrap();
    let bytes = signed(&center, &basic(&center, 1));
    let text = String::from_utf8(bytes.clone()).unwrap();
    let revoked = text.replacen("\"revoked\":false", "\"revoked\":true", 1);
    assert_eq!(
        verify(revoked.as_bytes(), &public).err(),
        Some(Error::Signature)
    );
    let revision = text.replacen("\"revision\":1", "\"revision\":9", 1);
    assert_eq!(
        verify(revision.as_bytes(), &public).err(),
        Some(Error::Signature)
    );
    // Подпись Ed25519 цела, ML-DSA заменена: одной половины недостаточно.
    let pq_at = text.find("\"mldsa65\":\"").unwrap() + 11;
    let mut flipped = bytes.clone();
    flipped[pq_at] = if flipped[pq_at] == b'0' { b'1' } else { b'0' };
    assert_eq!(verify(&flipped, &public).err(), Some(Error::Signature));
}

#[test]
fn foreign_owner_non_canonical_and_unknown_fields_are_refused() {
    let center = owner();
    let other = owner();
    let bytes = signed(&center, &basic(&center, 1));
    assert_eq!(
        verify(&bytes, &other.public().unwrap()).err(),
        Some(Error::Group)
    );
    let public = center.public().unwrap();
    let mut spaced = b" ".to_vec();
    spaced.extend_from_slice(&bytes);
    assert_eq!(verify(&spaced, &public).err(), Some(Error::Format));
    let text = String::from_utf8(bytes).unwrap();
    let extra = text.replacen("{\"list\":", "{\"extra\":1,\"list\":", 1);
    assert_eq!(verify(extra.as_bytes(), &public).err(), Some(Error::Format));
    assert_eq!(
        verify(&vec![b' '; MAX_DOCUMENT_BYTES + 1], &public).err(),
        Some(Error::Limit)
    );
    // Свой список чужой группы владелец не подписывает.
    assert_eq!(sign(&center, &basic(&other, 1)).err(), Some(Error::Group));
}

#[test]
fn lifetime_is_one_to_thirty_days() {
    let center = owner();
    let mut list = basic(&center, 1);
    list.expires_at = list.issued_at + DAY_SECS - 1;
    assert_eq!(list.validate(), Err(Error::Lifetime));
    list.expires_at = list.issued_at + 30 * DAY_SECS + 1;
    assert_eq!(list.validate(), Err(Error::Lifetime));
    list.expires_at = list.issued_at - 1;
    assert_eq!(list.validate(), Err(Error::Lifetime));
    list.expires_at = list.issued_at + DAY_SECS;
    list.slots.clear();
    list.validate().unwrap();
}

#[test]
fn duplicate_ids_keys_codes_and_bad_slots_are_refused() {
    let center = owner();
    let base = basic(&center, 1);
    let mut list = base.clone();
    list.devices.push(device("phone", 3));
    assert_eq!(list.validate(), Err(Error::Format), "same device_id");
    let mut list = base.clone();
    list.devices.push(device("laptop", 1));
    assert_eq!(list.validate(), Err(Error::Format), "same key");
    let mut list = base.clone();
    list.slots.push(slot("phone", &code(9), NOW + DAY_SECS));
    assert_eq!(
        list.validate(),
        Err(Error::Format),
        "slot named like a device"
    );
    let mut list = base.clone();
    list.slots.push(slot("watch", &code(2), NOW + DAY_SECS));
    assert_eq!(list.validate(), Err(Error::Format), "same code");
    let mut list = base.clone();
    list.slots[0].expires_at = NOW + 7 * DAY_SECS + 1;
    assert_eq!(list.validate(), Err(Error::Format), "slot over 7 days");
    let mut list = base.clone();
    list.slots[0].expires_at = NOW;
    assert_eq!(list.validate(), Err(Error::Format), "slot already over");
    let mut list = base.clone();
    list.devices[0].device_id = "Phone".into();
    assert_eq!(list.validate(), Err(Error::Format), "device id alphabet");
    let mut list = base.clone();
    list.devices[0].spki_sha256 = "AB".repeat(32);
    assert_eq!(list.validate(), Err(Error::Format), "uppercase hex");
    let mut list = base;
    list.revision = 0;
    assert_eq!(list.validate(), Err(Error::Format), "revision zero");
}

#[test]
fn full_list_fits_and_one_more_entry_is_refused() {
    let center = owner();
    let mut list = draft(&center, 1);
    for n in 0..MAX_ENTRIES {
        let mut entry = device(&format!("device-{n:03}"), 0);
        entry.spki_sha256 = format!("{n:064x}");
        list.devices.push(entry);
    }
    let bytes = signed(&center, &list);
    assert!(bytes.len() <= MAX_DOCUMENT_BYTES, "{}", bytes.len());
    verify(&bytes, &center.public().unwrap()).unwrap();
    list.slots.push(slot("one-more", &code(1), NOW + DAY_SECS));
    assert_eq!(list.validate(), Err(Error::Limit));
}
