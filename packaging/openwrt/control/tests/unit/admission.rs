use super::*;

#[test]
fn failed_admission_cannot_write_config_or_start_service() {
    let mut calls = Vec::new();
    let error = enable_with(|program, args| {
        calls.push((program.to_owned(), args.join(" ")));
        Err("Отказ ускорения".into())
    })
    .unwrap_err();
    assert_eq!(calls, [(GATEWAY.into(), "admit".into())]);
    let text = error.to_string();
    assert!(text.starts_with("Enabling was rejected before any changes"));
    assert!(text.contains("Then reboot the router") && text.contains("\nВключение отвергнуто"));
}

#[test]
fn successful_admission_precedes_every_mutation() {
    let mut calls = Vec::new();
    enable_with(|program, args| {
        calls.push(if args.is_empty() {
            program.to_owned()
        } else {
            args.join(" ")
        });
        Ok(())
    })
    .unwrap();
    assert_eq!(
        calls,
        [
            "admit",
            "set aegis.main.enabled=1",
            "commit aegis",
            SYNC,
            "start"
        ]
    );
}

#[test]
fn disabling_removes_the_block_last_and_confirms_it() {
    let mut calls = Vec::new();
    disable_with(
        |program, args| {
            calls.push(if args.is_empty() {
                program.to_owned()
            } else {
                args.join(" ")
            });
            Ok(())
        },
        || Ok(true),
    )
    .unwrap();
    assert_eq!(
        calls,
        [
            "set aegis.main.enabled=0",
            "commit aegis",
            SYNC,
            "stop",
            "remove"
        ]
    );
}

#[test]
fn interrupted_disable_never_reaches_remove_or_claims_success() {
    for step in ["set aegis.main.enabled=0", "commit aegis", "stop"] {
        let mut calls = Vec::new();
        let result = disable_with(
            |_, args| {
                calls.push(args.join(" "));
                if args.join(" ") == step {
                    return Err("Обрыв".into());
                }
                Ok(())
            },
            || panic!("проверка не должна начаться"),
        );
        assert!(result.is_err());
        assert!(!calls.contains(&"remove".to_owned()));
    }
    assert!(disable_with(|_, _| Ok(()), || Ok(false)).is_err());
}
