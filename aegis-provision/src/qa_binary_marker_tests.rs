use super::*;

#[test]
fn qa_wire_marker_detects_renamed_payload_not_source_text() {
    assert!(contains_qa_wire(b"ELF\0AEGIS_QA_CLIENT_WIRE_ONLY_V1\0tail"));
    assert!(!contains_qa_wire(b"aegis-client-wire documentation"));
    assert!(!contains_qa_wire(br"\0AEGIS_QA_CLIENT_WIRE_ONLY_V1\0"));
    assert!(!contains_qa_wire(b"ordinary product binary"));
}
