//! Shared packaging rejection predicate, not a QA actor dependency.
//! Keep the detector encoded so shipping detectors do not embed the QA tag.
pub const TAG_LEN: usize = 30;

pub fn contains_qa_wire(bytes: &[u8]) -> bool {
    let encoded = std::hint::black_box([
        165u8, 228, 224, 226, 236, 246, 250, 244, 228, 250, 230, 233, 236, 224, 235, 241, 250, 242,
        236, 247, 224, 250, 234, 235, 233, 252, 250, 243, 148, 165,
    ]);
    bytes.windows(TAG_LEN).any(|window| {
        window
            .iter()
            .zip(encoded)
            .all(|(actual, encoded)| *actual ^ 0xa5 == encoded)
    })
}

#[cfg(test)]
#[path = "qa_binary_marker_tests.rs"]
mod tests;
