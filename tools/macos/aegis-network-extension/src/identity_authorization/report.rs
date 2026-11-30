use super::*;

// ---------------------------------------------------------------------------
// CHG-2026-11-12-24: what a refused rule holds, for the refusal report.
//
// Friend 1 (AEGIS 58, macOS 27.0.1) got `identity_authorization_right_
// inadmissible` and no prompt, and nothing said which check failed. The
// host now writes one `authorization_rule` line before the refusal code:
// each check that failed and the raw value of every judged field, every key
// of the rule and the languages of its prompt. A rule holds no credential,
// so nothing secret is written; the admission itself is unchanged.

/// What the parser saw beyond the judged fields (report only).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RuleShape {
    /// Every top-level key, sorted (`report_token` form, at most
    /// `MAX_REPORT_KEYS`).
    pub(crate) keys: Vec<String>,
    /// The keys of `default-prompt` (`""` is the description itself).
    pub(crate) prompt_langs: Vec<String>,
    /// Judged keys present with an unexpected type.
    pub(crate) malformed: Vec<String>,
}

/// Bound for the keys a report lists.
pub(super) const MAX_REPORT_KEYS: usize = 48;

/// One shaped reading of a right (`read_right_shaped`): `None` when it is
/// not defined.
pub(crate) type ShapedRead = Result<Option<(RightDefinition, RuleShape)>, &'static str>;

/// A key, language or short value as one word of the report: letters,
/// digits and `.-_:` kept, anything else `?`, at most 64 characters; the
/// empty string as `""`.
pub(crate) fn report_token(text: &str) -> String {
    if text.is_empty() {
        return "\"\"".into();
    }
    text.chars()
        .take(64)
        .map(|c| {
            if c.is_alphanumeric() || ".-_:".contains(c) {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// Prompt text as one word of the report: spaces as `_`, other characters
/// outside letters, digits and `.,-_'()«»` as `?`, at most 160 characters.
fn report_text(text: &str) -> String {
    text.chars()
        .take(160)
        .map(|c| {
            if c.is_whitespace() {
                '_'
            } else if c.is_alphanumeric() || ".,-_'()«»".contains(c) {
                c
            } else {
                '?'
            }
        })
        .collect()
}

fn report_list(items: &[String]) -> String {
    if items.is_empty() {
        "-".into()
    } else {
        items.join(",")
    }
}

fn report_flag(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "true",
        Some(false) => "false",
        None => "absent",
    }
}

fn report_number(value: Option<i64>) -> String {
    value.map_or_else(|| "absent".into(), |number| number.to_string())
}

fn report_string(value: Option<&str>) -> String {
    value.map_or_else(|| "absent".into(), report_token)
}

/// Each check of `aegis_right_admissible` that `definition` fails, as
/// `field:raw-value`, in the order the checks run. Empty exactly when the
/// rule is admissible (the tests pin this for every single weakening).
pub(crate) fn admission_failures(right: &CStr, definition: &RightDefinition) -> Vec<String> {
    let mut failed = Vec::new();
    if definition.class.as_deref() != Some("user") {
        failed.push(format!(
            "class:{}",
            report_string(definition.class.as_deref())
        ));
    }
    if definition.group.as_deref() != Some("admin") {
        failed.push(format!(
            "group:{}",
            report_string(definition.group.as_deref())
        ));
    }
    if definition.shared != Some(false) {
        failed.push(format!("shared:{}", report_flag(definition.shared)));
    }
    if !definition
        .timeout
        .is_some_and(|timeout| (0..=RIGHT_TIMEOUT_SECS).contains(&timeout))
    {
        failed.push(format!("timeout:{}", report_number(definition.timeout)));
    }
    if definition.authenticate_user == Some(false) {
        failed.push("authenticate-user:false".into());
    }
    if definition.allow_root == Some(true) {
        failed.push("allow-root:true".into());
    }
    if definition.session_owner == Some(true) {
        failed.push("session-owner:true".into());
    }
    if definition.escalating {
        failed.push("escalating:present".into());
    }
    if definition.malformed {
        failed.push("malformed:present".into());
    }
    if definition.password_only != Some(true) {
        failed.push(format!(
            "password-only:{}",
            report_flag(definition.password_only)
        ));
    }
    let ours = right_text(right).0.to_str().ok();
    if definition.default_prompt.as_deref() != ours {
        failed.push(match definition.default_prompt {
            Some(_) => "default-prompt:other".into(),
            None => "default-prompt:absent".into(),
        });
    }
    if definition.prompt_differs {
        failed.push("default-prompt:differs".into());
    }
    failed
}

/// `equal` when every language copy matches our prompt, `differs` when a
/// copy does not match the `""` text, `other` when copies match a `""`
/// text that is not ours, `none` when there is no language copy.
fn prompt_copy_label(
    right: &CStr,
    definition: &RightDefinition,
    shape: &RuleShape,
) -> &'static str {
    if definition.prompt_differs {
        return "differs";
    }
    let extra = shape.prompt_langs.iter().any(|lang| lang != "\"\"");
    if !extra {
        return "none";
    }
    let ours = right_text(right).0.to_str().ok();
    if definition.default_prompt.as_deref() == ours {
        "equal"
    } else {
        "other"
    }
}

/// The `authorization_rule` line for an AEGIS right (`menu_model::
/// RULE_LINE_PREFIX`): its state as the host judges it, the failed checks,
/// then the raw fields. `read` is the shaped reading of `right`.
pub(crate) fn rule_report(right: &CStr, read: ShapedRead) -> String {
    let name = report_token(&right.to_string_lossy());
    let (definition, shape) = match read {
        Err(_) => return format!("authorization_rule right={name} state=unavailable failed=-"),
        Ok(None) => return format!("authorization_rule right={name} state=unregistered failed=-"),
        Ok(Some(read)) => read,
    };
    let failed = admission_failures(right, &definition);
    let state = if failed.is_empty() {
        "admitted"
    } else {
        "inadmissible"
    };
    let ours = right_text(right).0.to_str().ok();
    let prompt = match definition.default_prompt.as_deref() {
        None => "absent".to_owned(),
        Some(text) if Some(text) == ours => "ours".to_owned(),
        Some(text) => format!("other:{}", report_text(text)),
    };
    let copies = prompt_copy_label(right, &definition, &shape);
    format!(
        "authorization_rule right={name} state={state} failed={} keys={} prompt_langs={} malformed_keys={} class={} group={} shared={} timeout={} authenticate-user={} allow-root={} session-owner={} password-only={} default-prompt={prompt} prompt_copies={copies}",
        report_list(&failed),
        report_list(&shape.keys),
        report_list(&shape.prompt_langs),
        report_list(&shape.malformed),
        report_string(definition.class.as_deref()),
        report_string(definition.group.as_deref()),
        report_flag(definition.shared),
        report_number(definition.timeout),
        report_flag(definition.authenticate_user),
        report_flag(definition.allow_root),
        report_flag(definition.session_owner),
        report_flag(definition.password_only),
    )
}

/// The `authorization_rule` line for Apple's `PROOF_RIGHT`: its state as
/// `proof_rule_admitted` judges it, its own fields and each delegate's
/// verdict (`name:admitted|refused|absent|unavailable`).
pub(crate) fn proof_report(read: impl Fn(&CStr) -> ShapedRead) -> String {
    let name = report_token(&PROOF_RIGHT.to_string_lossy());
    let judged = |right: &CStr| read(right).map(|read| read.map(|(definition, _)| definition));
    let state = match proof_rule_admitted(judged) {
        Ok(()) => "admitted",
        Err(code) if code == IDENTITY_CODES.unavailable => "unavailable",
        Err(_) => "unexpected",
    };
    let (proof, shape) = match read(PROOF_RIGHT) {
        Err(_) => return format!("authorization_rule right={name} state=unavailable failed=-"),
        Ok(None) => return format!("authorization_rule right={name} state=unregistered failed=-"),
        Ok(Some(read)) => read,
    };
    let delegates = proof.rules.clone().unwrap_or_default();
    let verdicts: Vec<String> = delegates
        .iter()
        .map(|delegate| {
            let verdict = match CString::new(delegate.as_str()).map(|right| judged(&right)) {
                Ok(Ok(Some(definition))) if proof_delegate_admitted(delegate, &definition) => {
                    "admitted"
                }
                Ok(Ok(Some(_))) => "refused",
                Ok(Ok(None)) => "absent",
                Ok(Err(_)) | Err(_) => "unavailable",
            };
            format!("{}:{verdict}", report_token(delegate))
        })
        .collect();
    format!(
        "authorization_rule right={name} state={state} failed=- keys={} malformed_keys={} class={} k-of-n={} delegates={} mechanisms={}",
        report_list(&shape.keys),
        report_list(&shape.malformed),
        report_string(proof.class.as_deref()),
        report_number(proof.k_of_n),
        report_list(&verdicts),
        proof
            .mechanisms
            .as_deref()
            .map_or_else(|| "absent".into(), |list| list.len().to_string()),
    )
}

/// CHG-2026-11-12-24: the `authorization_rule` line to write before an
/// exit-67 `code` that refused without a prompt because of a rule: the
/// AEGIS right's (`*_right_inadmissible`, `*_right_unregistered`) or
/// Apple's proof right's (`identity_authorization_proof_rule_unexpected`),
/// read again, read-only. `None` for every other code.
pub fn refusal_report(code: &str) -> Option<String> {
    if code == "identity_authorization_proof_rule_unexpected" {
        return Some(proof_report(read_right_shaped));
    }
    let base = code
        .strip_suffix("_right_inadmissible")
        .or_else(|| code.strip_suffix("_right_unregistered"))?;
    let right = match base {
        "identity_authorization" => IDENTITY_RIGHT,
        "filter_authorization" => FILTER_RIGHT,
        "gateway_authorization" => GATEWAY_RIGHT,
        _ => return None,
    };
    Some(rule_report(right, read_right_shaped(right)))
}
