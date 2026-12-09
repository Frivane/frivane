use super::network::{replace, Inventory, NetworkOwner, Protocol, UpdateError};
use super::tests::{manifest, signed, trust};

fn inventory() -> Inventory {
    let fleet = trust().verify(&signed(manifest()), 100, None).unwrap();
    Inventory::from_fleet(&fleet, 100, &[Protocol::Tcp, Protocol::Udp]).unwrap()
}

#[test]
fn inventory_covers_every_server_and_issuer_without_bundle_addresses() {
    let pins = inventory();
    assert_eq!(pins.relay().len(), 3);
    assert_eq!(pins.enrollment().len(), 3);
    assert_eq!(pins.routes().len(), 3);
    assert_eq!(pins.protocols(), [Protocol::Tcp, Protocol::Udp]);
    assert!(pins.relay().contains(&"192.0.2.2:443".parse().unwrap()));
    assert!(pins.relay().contains(&"[2001:db8::3]:443".parse().unwrap()));
    assert!(!pins.relay().contains(&"192.0.2.99:443".parse().unwrap()));
    let fleet = trust().verify(&signed(manifest()), 100, None).unwrap();
    assert!(Inventory::from_fleet(&fleet, 200, &[Protocol::Tcp]).is_err());
    assert!(Inventory::from_fleet(&fleet, 100, &[]).is_err());
}

#[derive(Default)]
struct Owner {
    events: Vec<&'static str>,
    fail: Option<&'static str>,
    closed: bool,
}

impl Owner {
    fn step(&mut self, event: &'static str) -> Result<(), &'static str> {
        self.events.push(event);
        if self.fail == Some(event) {
            Err(event)
        } else {
            Ok(())
        }
    }
}

impl NetworkOwner for Owner {
    type Error = &'static str;

    fn close_and_drain(&mut self) -> Result<(), Self::Error> {
        self.step("close")?;
        self.closed = true;
        Ok(())
    }

    fn replace_routes(&mut self, _: &Inventory) -> Result<(), Self::Error> {
        assert!(self.closed);
        self.step("routes")
    }

    fn replace_firewall(&mut self, _: &Inventory) -> Result<(), Self::Error> {
        assert!(self.closed);
        self.step("firewall")
    }

    fn persist(&mut self, _: &Inventory) -> Result<(), Self::Error> {
        assert!(self.closed);
        self.step("persist")
    }

    fn open(&mut self, _: &Inventory) -> Result<(), Self::Error> {
        assert!(self.closed);
        self.step("open")?;
        self.closed = false;
        Ok(())
    }
}

#[test]
fn replacement_opens_only_after_routes_firewall_and_durable_publication() {
    let mut owner = Owner::default();
    replace(&mut owner, &inventory(), || 100).unwrap();
    assert_eq!(
        owner.events,
        ["close", "routes", "firewall", "persist", "open"]
    );
    assert!(!owner.closed);
}

#[test]
fn every_interrupted_replacement_stays_closed_and_stops_at_first_failure() {
    for (index, step) in ["close", "routes", "firewall", "persist", "open"]
        .into_iter()
        .enumerate()
    {
        let mut owner = Owner {
            fail: Some(step),
            ..Owner::default()
        };
        assert_eq!(
            replace(&mut owner, &inventory(), || 100),
            Err(UpdateError::Backend(step))
        );
        assert_eq!(owner.events.len(), index + 1);
        // A failed close has changed nothing. All later failures retain the
        // kernel block; they must never call open as cleanup/rollback.
        assert_eq!(owner.closed, index != 0);
    }
}

#[test]
fn expiry_or_clock_rollback_during_replacement_cannot_reopen_traffic() {
    for finish in [99, 200] {
        let mut clock = [100, finish].into_iter();
        let mut owner = Owner::default();
        assert!(replace(&mut owner, &inventory(), || clock.next().unwrap()).is_err());
        assert!(owner.closed);
        assert_eq!(owner.events, ["close", "routes", "firewall", "persist"]);
    }
}
