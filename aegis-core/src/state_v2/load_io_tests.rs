use super::*;

#[tokio::test]
async fn f19_actual_load_refuses_file_larger_than_sixteen_mib() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("oversized.json");
    std::fs::File::create(&path)
        .unwrap()
        .set_len(STATE_FILE_LIMIT + 1)
        .unwrap();
    let result =
        AsyncStateStore::load_with_admission(path, StateBlockingAdmission::new(1, 4)).await;
    assert!(
        matches!(result, Err(AegisError::Config(reason)) if reason == "state_snapshot_file_too_large")
    );
}

#[tokio::test]
async fn f19_load_admission_precedes_parent_creation_even_for_absent_state() {
    let root = tempfile::tempdir().unwrap();
    let parent = root.path().join("must-not-create");
    let path = parent.join("state.json");
    let result =
        AsyncStateStore::load_with_admission(path, StateBlockingAdmission::new(1, 0)).await;
    assert!(
        matches!(result, Err(AegisError::Config(reason)) if reason == "state_blocking_admission_saturated")
    );
    assert!(
        !parent.exists(),
        "refused load must perform no parent-directory I/O"
    );
}

#[tokio::test]
async fn f19_load_admission_precedes_open_and_read_errors() {
    let root = tempfile::tempdir().unwrap();
    // Opening/reading a directory is an I/O error, but no I/O is admitted here.
    let result = AsyncStateStore::load_with_admission(
        root.path().to_owned(),
        StateBlockingAdmission::new(1, 0),
    )
    .await;
    assert!(
        matches!(result, Err(AegisError::Config(reason)) if reason == "state_blocking_admission_saturated")
    );
}

#[tokio::test]
async fn f19_admitted_missing_state_and_small_state_preserve_load_behavior() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("private/state.json");
    let admission = StateBlockingAdmission::new(1, 8);
    let store = AsyncStateStore::load_with_admission(path.clone(), admission.clone())
        .await
        .unwrap();
    assert!(!store.is_dirty());
    assert!(path.parent().unwrap().is_dir());
    std::fs::write(&path, b"{}").unwrap();
    assert!(AsyncStateStore::load_with_admission(path, admission)
        .await
        .is_ok());
}
