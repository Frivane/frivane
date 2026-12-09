use super::super::*;
use crate::own_fleet::{envelope_store_tests::Fixture, remember_async, update_async};
use aegis_core::RelaySettings;
use std::{os::unix::fs::MetadataExt, sync::mpsc, thread, time::Duration};

fn settings(fixture: &Fixture) -> RelaySettings {
    let dir = fixture.directory.path();
    RelaySettings {
        server: "192.0.2.1:443".into(),
        server_name: "relay.example.invalid".into(),
        inner_tls: Some(aegis_core::secure_channel::ClientSettings {
            kx_floor: None,
            server_name: "inner.example.invalid".into(),
            server_ca: dir.join("device-ca.pem"),
            cert: dir.join("device.pem"),
            key: dir.join("device.key"),
        }),
        ..Default::default()
    }
}

#[derive(Clone, Copy)]
enum Write {
    Preference,
    Update,
    CliUpdate,
}

async fn timer_during_writes(operation: Write) {
    let fixture = Fixture::new();
    let dir = fixture.directory.path();
    let now = aegis_core::secure_channel::registry::unix_now().unwrap();
    install(
        dir,
        fixture.binding.clone(),
        &fixture.document(1, now, now + 60),
        now,
    )
    .unwrap();
    let settings = settings(&fixture);
    let bytes = fixture.document(2, now, now + 60);
    let input = dir.join("received.json");
    fs::write(&input, &bytes).unwrap();
    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        fleet: crate::own_fleet::cli::FleetArgs,
    }
    use clap::Parser;
    let args = Cli::try_parse_from([
        "client",
        "--identity-dir",
        dir.to_str().unwrap(),
        "update",
        "--manifest",
        input.to_str().unwrap(),
    ])
    .unwrap()
    .fleet;
    let gate = mutation_lock::for_directory(dir).unwrap();
    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let holder = thread::spawn(move || {
        let _guard = gate.lock().unwrap();
        held_tx.send(()).unwrap();
        // A watchdog lets even the blocking regression terminate.
        release_rx.recv_timeout(Duration::from_secs(2)).is_ok()
    });
    held_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let write = |settings| {
        let bytes = bytes.clone();
        let args = args.clone();
        tokio::spawn(async move {
            match operation {
                Write::Preference => remember_async(settings, now).await,
                Write::Update => update_async(settings, bytes, now).await,
                Write::CliUpdate => crate::own_fleet::cli::run_async(&args).await,
            }
        })
    };
    let first = write(settings.clone());
    let second = write(settings);
    tokio::time::sleep(Duration::from_millis(30)).await;
    let waited = !first.is_finished() && !second.is_finished();
    let timer_released_writer = release_tx.send(()).is_ok();
    let released_before_watchdog = holder.join().unwrap();
    first.await.unwrap().unwrap();
    second.await.unwrap().unwrap();
    assert!(
        waited,
        "both writes must still be waiting for the directory mutex"
    );
    assert!(
        timer_released_writer && released_before_watchdog,
        "runtime timer was blocked by storage"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn two_authentication_preferences_do_not_block_the_runtime_timer() {
    timer_during_writes(Write::Preference).await;
}

#[tokio::test(flavor = "current_thread")]
async fn two_updates_do_not_block_the_runtime_timer() {
    timer_during_writes(Write::Update).await;
}

#[tokio::test(flavor = "current_thread")]
async fn cli_update_does_not_block_the_runtime_timer() {
    timer_during_writes(Write::CliUpdate).await;
}

#[test]
fn repeated_success_of_the_same_server_does_not_publish_either_file() {
    let fixture = Fixture::new();
    let dir = fixture.directory.path();
    install(
        dir,
        fixture.binding.clone(),
        &fixture.document(1, 100, 200),
        100,
    )
    .unwrap();
    let settings = settings(&fixture);
    crate::own_fleet::remember(&settings, 101).unwrap();
    let paths = [dir.join(FILE), dir.join(checkpoint::FILE)];
    let before = paths
        .each_ref()
        .map(|path| (fs::read(path).unwrap(), fs::metadata(path).unwrap().ino()));
    crate::own_fleet::remember(&settings, 102).unwrap();
    let after = paths
        .each_ref()
        .map(|path| (fs::read(path).unwrap(), fs::metadata(path).unwrap().ino()));
    assert_eq!(
        before, after,
        "an unchanged preference must not rename either file"
    );
    assert!(crate::own_fleet::remember(&settings, 200).is_err());
    assert!(crate::own_fleet::remember(&settings, 100).is_err());
}
