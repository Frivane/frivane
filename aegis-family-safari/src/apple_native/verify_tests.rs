use super::verify::{decide, pins_match, VerifyOnce};

#[test]
fn empty_chain_is_refused_and_pins_must_match() {
    let a = [1u8; 32];
    let b = [2u8; 32];
    assert!(!pins_match(&[], &[]));
    assert!(pins_match(&[a], &[]));
    assert!(pins_match(&[b, a], &[a]));
    assert!(!pins_match(&[b], &[a]));
    assert!(!decide(false, &[a], &[a]));
    assert!(decide(true, &[a], &[a]));
}

#[test]
fn complete_is_answered_once_and_a_lost_answer_is_no() {
    let mut once = VerifyOnce::default();
    assert!(!once.accepted());
    assert_eq!(once.answer(true), Some(true));
    assert_eq!(once.answer(false), None);
    assert_eq!(once.abandon(), None);
    assert!(once.accepted());

    let mut lost = VerifyOnce::default();
    assert_eq!(lost.abandon(), Some(false));
    assert!(!lost.accepted());
}
