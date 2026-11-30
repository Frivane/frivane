use super::native_test::Value;
use super::*;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
};

/// An authority that issued forms at a time: valid until `ttl` has passed,
/// destroyed by its first verification, like authd under the registered
/// non-shared rule.
struct FakeAuthority {
    now: Cell<u64>,
    ttl: u64,
    issued: RefCell<HashMap<[u8; EXTERNAL_FORM_LENGTH], u64>>,
    calls: Cell<u32>,
    next: Cell<u8>,
}
impl FakeAuthority {
    fn new(ttl: u64) -> Self {
        Self {
            now: Cell::new(100),
            ttl,
            issued: RefCell::new(HashMap::new()),
            calls: Cell::new(0),
            next: Cell::new(1),
        }
    }
    fn issue(&self) -> [u8; EXTERNAL_FORM_LENGTH] {
        let mut form = [0xA5; EXTERNAL_FORM_LENGTH];
        form[0] = self.next.get();
        self.next.set(self.next.get() + 1);
        self.issued.borrow_mut().insert(form, self.now.get());
        form
    }
}
impl FormVerifier for FakeAuthority {
    fn verify(&self, form: &[u8; EXTERNAL_FORM_LENGTH]) -> Result<(), &'static str> {
        self.calls.set(self.calls.get() + 1);
        let issued = self
            .issued
            .borrow_mut()
            .remove(form)
            .ok_or("identity_authorization_invalid")?;
        if self.now.get() >= issued + self.ttl {
            return Err("identity_authorization_expired");
        }
        Ok(())
    }
}

/// A verifier that admits every well-formed form, every time: only the
/// gate's own memory can refuse a replay to it.
#[derive(Default)]
struct Lenient {
    calls: Cell<u32>,
}
impl FormVerifier for Lenient {
    fn verify(&self, _: &[u8; EXTERNAL_FORM_LENGTH]) -> Result<(), &'static str> {
        self.calls.set(self.calls.get() + 1);
        Ok(())
    }
}

/// Apple's rules as `security authorizationdb read` shows them on macOS
/// 26.5 (25F84).
fn apple_rules() -> HashMap<String, RightDefinition> {
    let user =
        |group: Option<&str>, authenticate: bool, root: bool, timeout: i64| RightDefinition {
            class: Some("user".into()),
            group: group.map(str::to_owned),
            shared: Some(false),
            timeout: Some(timeout),
            authenticate_user: Some(authenticate),
            allow_root: Some(root),
            session_owner: Some(false),
            ..RightDefinition::default()
        };
    HashMap::from([
        (
            PROOF_RIGHT.to_str().unwrap().to_owned(),
            RightDefinition {
                class: Some("rule".into()),
                k_of_n: Some(1),
                rules: Some(PROOF_DELEGATES.map(String::from).to_vec()),
                escalating: true,
                ..RightDefinition::default()
            },
        ),
        ("is-root".into(), user(None, false, true, 2_147_483_647)),
        (
            "entitled".into(),
            RightDefinition {
                class: Some("evaluate-mechanisms".into()),
                shared: Some(true),
                mechanisms: Some(vec![ENTITLED_MECHANISM.into()]),
                escalating: true,
                ..RightDefinition::default()
            },
        ),
        (
            "_mbsetupuser-nonshared".into(),
            user(Some("_mbsetupuser"), false, false, 30),
        ),
        (
            PROOF_ADMIN_DELEGATE.into(),
            user(Some("admin"), true, false, 30),
        ),
    ])
}

fn reader(
    rules: &HashMap<String, RightDefinition>,
) -> impl Fn(&CStr) -> Result<Option<RightDefinition>, &'static str> + '_ {
    |right: &CStr| Ok(rules.get(right.to_str().unwrap()).cloned())
}

/// The host's Authorization Services, faked: a call log, rules, and the
/// status of each copy.
struct FakeHost {
    log: RefCell<Vec<String>>,
    rules: RefCell<HashMap<String, RightDefinition>>,
    register: Result<(), &'static str>,
    prompt_status: i32,
    proof_status: i32,
}
impl FakeHost {
    fn new() -> Self {
        Self {
            log: RefCell::new(Vec::new()),
            rules: RefCell::new(apple_rules()),
            register: Ok(()),
            prompt_status: 0,
            proof_status: 0,
        }
    }
}
impl HostAuthority for FakeHost {
    type Reference = u32;
    fn create(&self) -> Result<u32, &'static str> {
        self.log.borrow_mut().push("create".into());
        Ok(7)
    }
    fn read(&self, right: &CStr) -> Result<Option<RightDefinition>, &'static str> {
        Ok(self.rules.borrow().get(right.to_str().unwrap()).cloned())
    }
    fn register(&self, _: &u32, right: &CStr) -> Result<(), &'static str> {
        self.log
            .borrow_mut()
            .push(format!("register {}", right.to_str().unwrap()));
        self.register?;
        self.rules
            .borrow_mut()
            .insert(right.to_str().unwrap().into(), registered_definition(right));
        Ok(())
    }
    fn copy(&self, _: &u32, right: &CStr, interactive: bool, prompt: Option<&CStr>) -> i32 {
        self.log.borrow_mut().push(format!(
            "copy {} interactive={interactive} prompt={}",
            right.to_str().unwrap(),
            prompt.is_some()
        ));
        if interactive {
            self.prompt_status
        } else {
            self.proof_status
        }
    }
    fn external_form(&self, _: &u32) -> Result<[u8; EXTERNAL_FORM_LENGTH], &'static str> {
        self.log.borrow_mut().push("form".into());
        Ok([0x42; EXTERNAL_FORM_LENGTH])
    }
}

// ---------------------------------------------------------------------------
// B-06 macOS LAN gateway: the gateway right.

#[path = "identity_authorization/tests/provider.rs"]
mod provider;

#[path = "identity_authorization/tests/policy.rs"]
mod policy;

#[path = "identity_authorization/tests/host.rs"]
mod host;

#[path = "identity_authorization/tests/gateway.rs"]
mod gateway;

#[path = "identity_authorization/tests/report.rs"]
mod report;
