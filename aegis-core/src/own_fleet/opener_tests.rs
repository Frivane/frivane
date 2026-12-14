use super::opener::{open, AttemptEvidence, AttemptFailure, OpenError, ServerOpener};
use super::tests::{manifest, signed, trust};
use super::{Failure, Server};

struct Script {
    calls: Vec<String>,
    authenticated: bool,
    failure: Failure,
}

impl ServerOpener for Script {
    type Output = ();
    type Error = &'static str;

    async fn open(
        &mut self,
        server: &Server,
        evidence: &AttemptEvidence,
    ) -> Result<(), AttemptFailure<Self::Error>> {
        self.calls.push(server.id.clone());
        if self.calls.len() == 1 {
            if self.authenticated {
                evidence.mark_authenticated();
            }
            return Err(AttemptFailure {
                error: "failed",
                failure: self.failure,
            });
        }
        evidence.mark_authenticated();
        Ok(())
    }
}

#[tokio::test]
async fn shared_opener_exhausts_servers_in_order_after_transport_failure() {
    let fleet = trust().verify(&signed(manifest()), 100, None).unwrap();
    let mut script = Script {
        calls: vec![],
        authenticated: false,
        failure: Failure::TransportBeforeAuthentication,
    };
    let opened = open(&fleet, Some("second"), &mut script, || 100)
        .await
        .unwrap();
    assert_eq!(opened.server_id, "third");
    assert_eq!(script.calls, ["second", "third"]);
}

#[tokio::test]
async fn authentication_latches_even_if_adapter_mislabels_a_later_dial_error() {
    let fleet = trust().verify(&signed(manifest()), 100, None).unwrap();
    let mut script = Script {
        calls: vec![],
        authenticated: true,
        failure: Failure::TransportBeforeAuthentication,
    };
    assert!(matches!(
        open(&fleet, None, &mut script, || 100).await,
        Err(OpenError::Attempt("failed"))
    ));
    assert_eq!(script.calls, ["first"]);
}

#[tokio::test]
async fn shared_opener_never_rotates_on_configuration_or_authorization_failure() {
    let fleet = trust().verify(&signed(manifest()), 100, None).unwrap();
    for failure in [
        Failure::Configuration,
        Failure::Authorization,
        Failure::AfterAuthentication,
    ] {
        let mut script = Script {
            calls: vec![],
            authenticated: false,
            failure,
        };
        assert!(open(&fleet, None, &mut script, || 100).await.is_err());
        assert_eq!(script.calls, ["first"]);
    }
}

#[tokio::test]
async fn a_foreign_server_does_not_stop_the_cycle_and_is_reported() {
    let fleet = trust().verify(&signed(manifest()), 100, None).unwrap();
    let mut script = Script {
        calls: vec![],
        authenticated: false,
        failure: Failure::Trust,
    };
    let opened = open(&fleet, None, &mut script, || 100).await.unwrap();
    assert_eq!(script.calls, ["first", "second"]);
    assert_eq!(opened.server_id, "second");
    assert_eq!(opened.foreign, ["first"]);
}

#[tokio::test]
async fn foreign_servers_on_every_address_end_with_their_own_error() {
    struct Foreign(Vec<String>);
    impl ServerOpener for Foreign {
        type Output = ();
        type Error = &'static str;
        async fn open(
            &mut self,
            server: &Server,
            _: &AttemptEvidence,
        ) -> Result<(), AttemptFailure<Self::Error>> {
            self.0.push(server.id.clone());
            Err(AttemptFailure {
                error: "foreign",
                failure: Failure::Trust,
            })
        }
    }
    let fleet = trust().verify(&signed(manifest()), 100, None).unwrap();
    let mut script = Foreign(vec![]);
    let error = open(&fleet, Some("second"), &mut script, || 100)
        .await
        .err()
        .unwrap();
    assert_eq!(script.0, ["second", "third", "first"]);
    assert_eq!(
        error,
        OpenError::AllForeign(vec!["second".into(), "third".into(), "first".into()])
    );
}

#[tokio::test]
async fn mixed_foreign_and_offline_is_an_ordinary_failure() {
    struct Mixed(usize);
    impl ServerOpener for Mixed {
        type Output = ();
        type Error = &'static str;
        async fn open(
            &mut self,
            _: &Server,
            _: &AttemptEvidence,
        ) -> Result<(), AttemptFailure<Self::Error>> {
            self.0 += 1;
            Err(AttemptFailure {
                error: "down",
                failure: if self.0 == 1 {
                    Failure::Trust
                } else {
                    Failure::TransportBeforeAuthentication
                },
            })
        }
    }
    let fleet = trust().verify(&signed(manifest()), 100, None).unwrap();
    assert_eq!(
        open(&fleet, None, &mut Mixed(0), || 100).await.err(),
        Some(OpenError::Attempt("down"))
    );
}

#[tokio::test]
async fn chain_opener_uses_ingress_address_with_exit_identity_and_never_dials_exit() {
    struct ChainScript(Vec<Server>);
    impl ServerOpener for ChainScript {
        type Output = ();
        type Error = &'static str;
        async fn open(
            &mut self,
            server: &Server,
            _: &AttemptEvidence,
        ) -> Result<(), AttemptFailure<Self::Error>> {
            self.0.push(server.clone());
            Err(AttemptFailure {
                error: "offline",
                failure: Failure::TransportBeforeAuthentication,
            })
        }
    }
    let mut body = manifest();
    body.servers[0].role = super::ServerRole::FirstHop {
        next_server_id: "second".into(),
    };
    body.servers[0].outer_server_name = "ingress.example.invalid".into();
    body.servers[0].inner_server_name = "ingress-inner.example.invalid".into();
    body.servers[0].outer_ca_sha256 = "11".repeat(32);
    let fleet = trust().verify(&signed(body.clone()), 100, None).unwrap();
    // Even an old saved preference for B must not enable direct fallback.
    let mut script = ChainScript(vec![]);
    assert!(matches!(
        open(&fleet, Some("second"), &mut script, || 100).await,
        Err(OpenError::Attempt("offline"))
    ));
    assert_eq!(script.0.len(), 2);
    let selected = &script.0[0];
    assert_eq!(selected.id, "first");
    assert_eq!(selected.relay, body.servers[0].relay);
    assert_eq!(selected.enrollment, body.servers[0].enrollment);
    assert_eq!(
        selected.outer_server_name,
        body.servers[1].outer_server_name
    );
    assert_eq!(
        selected.inner_server_name,
        body.servers[1].inner_server_name
    );
    assert_eq!(selected.outer_ca_sha256, body.servers[1].outer_ca_sha256);
    assert_eq!(selected.inner_ca_sha256, body.servers[1].inner_ca_sha256);
    assert_eq!(script.0[1].id, "third");
}
