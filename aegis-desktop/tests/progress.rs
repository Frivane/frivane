use aegis_desktop::{
    distro::{plan, plan_hash, progress, select},
    model::{State, Step},
};
const BOOTS: [&str; 3] = [
    "18f3dacf-82de-40b2-84b5-70984462e423",
    "28f3dacf-82de-40b2-84b5-70984462e423",
    "38f3dacf-82de-40b2-84b5-70984462e423",
];

#[test]
fn both_reboots_resume_at_the_saved_next_command_after_serialization() {
    let p = plan(
        select("ID=ubuntu\nVERSION_ID=26.04").unwrap(),
        "/release",
        "x86_64",
    )
    .unwrap();
    let mut state = State {
        step: Step::PrepareDistro,
        plan_hash: plan_hash(&p),
        ..State::default()
    };
    let mut executed = Vec::new();
    let mut boot = 0;
    for _ in 0..30 {
        if state.step == Step::Assess {
            break;
        }
        if state.step == Step::AwaitReboot {
            let cursor = state.cursor;
            progress::advance(&mut state, &p, BOOTS[boot], |_| {
                panic!("must not execute before reboot")
            })
            .unwrap();
            assert_eq!(state.step, Step::AwaitReboot);
            assert_eq!(state.cursor, cursor);
            boot += 1;
            progress::advance(&mut state, &p, BOOTS[boot], |_| {
                panic!("reboot acknowledgement only")
            })
            .unwrap();
            assert_eq!(state.cursor, cursor);
        } else {
            progress::advance(&mut state, &p, BOOTS[boot], |s| {
                executed.push(s.id);
                Ok(())
            })
            .unwrap();
        }
        state = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
    }
    assert_eq!(boot, 2);
    assert_eq!(state.step, Step::Assess);
    assert_eq!(executed, p.iter().map(|s| s.id).collect::<Vec<_>>());
}

#[test]
fn refusal_or_changed_plan_never_advances_a_cursor() {
    let p = plan(
        select("ID=ubuntu\nVERSION_ID=26.04").unwrap(),
        "/release",
        "x86_64",
    )
    .unwrap();
    let mut state = State {
        step: Step::PrepareDistro,
        plan_hash: plan_hash(&p),
        ..State::default()
    };
    assert!(progress::advance(&mut state, &p, BOOTS[0], |_| Err("refused".into())).is_err());
    assert_eq!(state.cursor, 0);
    assert_eq!(state.step, Step::PrepareDistro);
    state.plan_hash = "old plan".into();
    assert!(progress::advance(&mut state, &p, BOOTS[0], |_| panic!("changed plan")).is_err());
    assert_eq!(state.cursor, 0);
}

#[test]
fn debian_requires_a_new_boot_after_the_initial_package_transaction() {
    let p = plan(
        select("ID=debian\nVERSION_ID=13").unwrap(),
        "/release",
        "x86_64",
    )
    .unwrap();
    let mut state = State {
        step: Step::PrepareDistro,
        plan_hash: plan_hash(&p),
        ..State::default()
    };
    progress::advance(&mut state, &p, BOOTS[0], |s| {
        assert_eq!(s.id, "package-reboot");
        Ok(())
    })
    .unwrap();
    assert_eq!(state.step, Step::AwaitReboot);
    progress::advance(&mut state, &p, BOOTS[0], |_| {
        panic!("detect/apply before reboot")
    })
    .unwrap();
    assert_eq!(state.step, Step::AwaitReboot);
    progress::advance(&mut state, &p, BOOTS[1], |_| panic!("acknowledgement only")).unwrap();
    progress::advance(&mut state, &p, BOOTS[1], |s| {
        assert_eq!(s.id, "detect");
        Ok(())
    })
    .unwrap();
}
