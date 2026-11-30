use super::*;
use std::fs;

const BOOT: &str = "11111111-2222-3333-4444-555555555555";

#[test]
fn owner_creation_is_atomic_and_lease_is_exclusive() {
    let t = tempfile::tempdir().unwrap();
    let p = Dir::fixture(t.path()).unwrap();
    let j = Journal::create(&p, BOOT, b"trusted controller", &mut Fault::default()).unwrap();
    assert!(Journal::load(&p).is_err());
    drop(j);
    let mut j = Journal::load(&p).unwrap();
    let n = j.record.generation;
    j.save(&mut Fault::default()).unwrap();
    drop(j);
    assert_eq!(Journal::load(&p).unwrap().record.generation, n + 1);
}

#[test]
fn foreign_store_and_changed_helper_are_preserved() {
    let t = tempfile::tempdir().unwrap();
    let p = Dir::fixture(t.path()).unwrap();
    fs::create_dir(t.path().join(STORE)).unwrap();
    fs::write(t.path().join(STORE).join("foreign"), b"kept").unwrap();
    assert!(Journal::create(&p, BOOT, b"controller", &mut Fault::default()).is_err());
    assert_eq!(
        fs::read(t.path().join(STORE).join("foreign")).unwrap(),
        b"kept"
    );
    let t = tempfile::tempdir().unwrap();
    let p = Dir::fixture(t.path()).unwrap();
    let j = Journal::create(&p, BOOT, b"controller", &mut Fault::default()).unwrap();
    drop(j);
    fs::write(t.path().join(STORE).join("controller"), b"changed").unwrap();
    assert!(Journal::load(&p).is_err());
}

#[test]
fn ledger_survives_a_reassigned_block_device_number() {
    let t = tempfile::tempdir().unwrap();
    let p = Dir::fixture(t.path()).unwrap();
    let j = Journal::create(&p, BOOT, b"controller", &mut Fault::default()).unwrap();
    let inode = j.record.store_id.1;
    drop(j);
    let path = t.path().join(STORE).join(MANIFEST);
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    shift_device(&mut value);
    let store = value["store_id"][0].as_u64().unwrap() + 256;
    value["store_id"][0] = serde_json::json!(store);
    fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    let j = Journal::load(&p).unwrap();
    assert_eq!(j.record.store_id.1, inode);
    assert_ne!(j.record.store_id.0, j.dir.id().0);
    assert_eq!(j.dir.read("controller", 64).unwrap().0, b"controller");
    let stamp = j.record.helper.clone();
    drop(j);
    let j = Journal::load(&p).unwrap();
    j.dir
        .remove("controller", &stamp, &mut Fault::default())
        .unwrap();
}

fn shift_device(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            if let Some(dev) = map.get("dev").and_then(serde_json::Value::as_u64) {
                map.insert("dev".into(), serde_json::json!(dev + 256));
            }
            for child in map.values_mut() {
                shift_device(child);
            }
        }
        serde_json::Value::Array(items) => {
            for child in items {
                shift_device(child);
            }
        }
        _ => {}
    }
}

#[test]
fn inert_preparation_can_resume_a_planned_but_unpublished_controller() {
    let t = tempfile::tempdir().unwrap();
    let p = Dir::fixture(t.path()).unwrap();
    let j = Journal::create(&p, BOOT, b"controller", &mut Fault::default()).unwrap();
    let old = j.record.helper.clone();
    j.dir
        .remove("controller", &old, &mut Fault::default())
        .unwrap();
    drop(j);
    let mut j = Journal::load(&p).unwrap();
    let new = j
        .dir
        .anonymous(b"controller", 0o700, &mut Fault::default())
        .unwrap();
    j.record.helper = new.stamp.clone();
    j.save(&mut Fault::default()).unwrap();
    j.dir
        .link("controller", &new, &mut Fault::default())
        .unwrap();
    drop(j);
    Journal::load(&p).unwrap();
}

#[test]
fn interrupted_journal_temp_is_removed_and_a_foreign_name_is_kept() {
    let t = tempfile::tempdir().unwrap();
    let p = Dir::fixture(t.path()).unwrap();
    let j = Journal::create(&p, BOOT, b"controller", &mut Fault::default()).unwrap();
    drop(j);
    let stale = format!(".journal-{}", "ab".repeat(32));
    fs::write(t.path().join(STORE).join(&stale), b"stale").unwrap();
    fs::write(t.path().join(STORE).join("notes"), b"kept").unwrap();
    let mut j = Journal::load(&p).unwrap();
    let generation = j.record.generation;
    j.save(&mut Fault::default()).unwrap();
    drop(j);
    assert!(!t.path().join(STORE).join(&stale).exists());
    assert_eq!(
        fs::read(t.path().join(STORE).join("notes")).unwrap(),
        b"kept"
    );
    assert_eq!(Journal::load(&p).unwrap().record.generation, generation + 1);

    let t = tempfile::tempdir().unwrap();
    let p = Dir::fixture(t.path()).unwrap();
    let j = Journal::create(&p, BOOT, b"controller", &mut Fault::default()).unwrap();
    drop(j);
    fs::write(t.path().join(STORE).join(".journal-nope"), b"kept").unwrap();
    let mut j = Journal::load(&p).unwrap();
    assert!(j.save(&mut Fault::default()).is_err());
    drop(j);
    assert_eq!(
        fs::read(t.path().join(STORE).join(".journal-nope")).unwrap(),
        b"kept"
    );
}
