use super::*;

/// The certificate as the menu shows it, from the provider's
/// `cert-status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertFacet {
    Unknown,
    /// `not_before` places the shared near-expiry window
    /// (`aegis_client::online_renewal_schedule::near_expiry_at`).
    Valid {
        not_before: Option<u64>,
        not_after: Option<u64>,
    },
    /// Due, in progress or issued and awaiting the relay's acknowledgement.
    Renewing {
        not_before: Option<u64>,
        not_after: Option<u64>,
    },
    /// v31: due while connected; it renews at the next Connect.
    Deferred {
        not_after: Option<u64>,
    },
    Failing {
        class: String,
        not_after: Option<u64>,
    },
    /// A journaled request awaits its answer; a Connect retries it.
    Pending,
    /// v32: the authority rejected the request; the old certificate works.
    Parked {
        not_after: Option<u64>,
    },
    /// v32: the relay no longer admits the installed certificate.
    Superseded,
    Expired {
        not_after: Option<u64>,
    },
    NotYetValid,
}

pub fn cert_facet(report: &CertStatusReport, now: u64) -> CertFacet {
    let not_after = report.not_after;
    let expired_by_clock = not_after.is_some_and(|end| end <= now);
    match report.state.as_str() {
        "expired" => CertFacet::Expired { not_after },
        "superseded" => CertFacet::Superseded,
        _ if expired_by_clock => CertFacet::Expired { not_after },
        "valid" => CertFacet::Valid {
            not_before: report.not_before,
            not_after,
        },
        "due" | "in_progress" | "renewed_pending_ack" => CertFacet::Renewing {
            not_before: report.not_before,
            not_after,
        },
        "deferred:guarded" => CertFacet::Deferred { not_after },
        "pending" => CertFacet::Pending,
        "parked" => CertFacet::Parked { not_after },
        "not_yet_valid" => CertFacet::NotYetValid,
        state => match state.strip_prefix("failed:") {
            Some(class) => CertFacet::Failing {
                class: class.to_owned(),
                not_after,
            },
            None => CertFacet::Unknown,
        },
    }
}

/// The time left as the menu says it: "9 days left", "quedan 9 días",
/// "осталось 9 дней". Whole units, rounded down; the largest unit that
/// is at least one.
pub fn time_left(seconds: u64) -> String {
    let (value, unit) = if seconds >= 86_400 {
        (seconds / 86_400, 0)
    } else if seconds >= 3_600 {
        (seconds / 3_600, 1)
    } else if seconds >= 60 {
        (seconds / 60, 2)
    } else {
        (seconds, 3)
    };
    if lang() == Lang::Ru {
        // день/час (masculine), минута/секунда (feminine).
        const FORMS: [[&str; 3]; 4] = [
            ["день", "дня", "дней"],
            ["час", "часа", "часов"],
            ["минута", "минуты", "минут"],
            ["секунда", "секунды", "секунд"],
        ];
        let form = match (value % 10, value % 100) {
            (1, tail) if tail != 11 => 0,
            (2..=4, tail) if !(12..=14).contains(&tail) => 1,
            _ => 2,
        };
        let verb = match (form, unit) {
            (0, 0 | 1) => "остался",
            (0, _) => "осталась",
            _ => "осталось",
        };
        format!("{verb} {value} {}", FORMS[unit][form])
    } else if lang() == Lang::Es {
        let (one, many) = match unit {
            0 => ("día", "días"),
            1 => ("hora", "horas"),
            2 => ("minuto", "minutos"),
            _ => ("segundo", "segundos"),
        };
        if value == 1 {
            format!("queda 1 {one}")
        } else {
            format!("quedan {value} {many}")
        }
    } else {
        const UNITS: [&str; 4] = ["day", "hour", "minute", "second"];
        let plural = if value == 1 { "" } else { "s" };
        format!("{value} {}{plural} left", UNITS[unit])
    }
}

/// `2026-11-05T14:00:00Z` as `2026-11-05 14:00 UTC`.
pub fn friendly_utc(seconds: u64) -> String {
    let text = utc_text(seconds);
    format!("{} {} UTC", &text[..10], &text[11..16])
}

impl CertFacet {
    /// Only a new identity (a new invitation, imported) helps.
    pub fn needs_new_identity(&self) -> bool {
        matches!(self, CertFacet::Expired { .. } | CertFacet::Superseded)
    }

    /// The certificate line of the menu.
    pub fn text(&self, now: u64) -> String {
        let until = |end: &Option<u64>| {
            end.map_or_else(|| tr("unknown", "неизвестно").to_owned(), friendly_utc)
        };
        // The rule the host line and the Linux/Windows clients use:
        // not_after - min(3 days, lifetime/10). Only a facet built without its
        // window start (never from a decoded report) falls back to the
        // three-day cap of that rule.
        let soon = |start: &Option<u64>, end: &Option<u64>| match (*start, *end) {
            (_, Some(end)) if end <= now => false,
            (Some(start), Some(end)) => {
                now >= aegis_client::online_renewal_schedule::near_expiry_at(start, end)
            }
            (None, Some(end)) => end - now <= EXPIRY_WARNING_SECS,
            (_, None) => false,
        };
        // Audit 32: " (9 days left)" while the certificate is still valid.
        let left = |end: &Option<u64>| {
            end.filter(|end| *end > now)
                .map_or_else(String::new, |end| format!(" ({})", time_left(end - now)))
        };
        let left_soon = |end: &Option<u64>| {
            end.filter(|end| *end > now)
                .map_or_else(String::new, |end| time_left(end - now))
        };
        let ru = lang() == Lang::Ru;
        let es = lang() == Lang::Es;
        match self {
            CertFacet::Unknown => tr("Certificate: not checked yet", "Сертификат: ещё не проверен").into(),
            CertFacet::Valid {
                not_before,
                not_after,
            } if soon(not_before, not_after) && ru => format!(
                "Сертификат: действует до {} ({}, скоро истечёт; обновится при следующем подключении)",
                until(not_after),
                left_soon(not_after)
            ),
            CertFacet::Valid {
                not_before,
                not_after,
            } if soon(not_before, not_after) && es => format!(
                "Certificado: válido hasta {} ({}, caduca pronto; se renueva en la próxima conexión)",
                until(not_after),
                left_soon(not_after)
            ),
            CertFacet::Valid {
                not_before,
                not_after,
            } if soon(not_before, not_after) => format!(
                "Certificate: valid until {} ({}, expires soon; renews at the next connect)",
                until(not_after),
                left_soon(not_after)
            ),
            CertFacet::Valid { not_after, .. } if ru => {
                format!("Сертификат: действует до {}", until(not_after))
            }
            CertFacet::Valid { not_after, .. } if es => {
                format!("Certificado: válido hasta {}", until(not_after))
            }
            CertFacet::Valid { not_after, .. } => {
                format!("Certificate: valid until {}", until(not_after))
            }
            CertFacet::Renewing {
                not_before,
                not_after,
            } if soon(not_before, not_after) && ru => format!(
                "Сертификат: обновляется (действует до {}, {})",
                until(not_after),
                left_soon(not_after)
            ),
            CertFacet::Renewing {
                not_before,
                not_after,
            } if soon(not_before, not_after) && es => format!(
                "Certificado: se está renovando (válido hasta {}, {})",
                until(not_after),
                left_soon(not_after)
            ),
            CertFacet::Renewing {
                not_before,
                not_after,
            } if soon(not_before, not_after) => format!(
                "Certificate: renewing (valid until {}, {})",
                until(not_after),
                left_soon(not_after)
            ),
            CertFacet::Renewing { not_after, .. } if ru => {
                format!("Сертификат: обновляется (действует до {})", until(not_after))
            }
            CertFacet::Renewing { not_after, .. } if es => {
                format!("Certificado: se está renovando (válido hasta {})", until(not_after))
            }
            CertFacet::Renewing { not_after, .. } => {
                format!("Certificate: renewing (valid until {})", until(not_after))
            }
            CertFacet::Deferred { not_after } if ru => format!(
                "Сертификат: обновление ждёт следующего подключения; отключитесь и подключитесь до {}{}",
                until(not_after),
                left(not_after)
            ),
            CertFacet::Deferred { not_after } if es => format!(
                "Certificado: la renovación espera a la próxima conexión; desconéctese y conéctese antes de {}{}",
                until(not_after),
                left(not_after)
            ),
            CertFacet::Deferred { not_after } => format!(
                "Certificate: renewal waits for the next connect; disconnect and connect before {}{}",
                until(not_after),
                left(not_after)
            ),
            CertFacet::Failing { class, not_after } if ru => format!(
                "Сертификат: обновление не удаётся ({class}); действует до {}{}",
                until(not_after),
                left(not_after)
            ),
            CertFacet::Failing { class, not_after } if es => format!(
                "Certificado: la renovación no se completa ({class}); válido hasta {}{}",
                until(not_after),
                left(not_after)
            ),
            CertFacet::Failing { class, not_after } => format!(
                "Certificate: renewal failing ({class}); valid until {}{}",
                until(not_after),
                left(not_after)
            ),
            CertFacet::Pending => tr(
                "Certificate: renewal pending; Connect retries it",
                "Сертификат: обновление ожидает; «Подключить» повторит его",
            )
            .into(),
            CertFacet::Parked { not_after } if ru => format!(
                "Сертификат: обновление отложено; действует до {}{}",
                until(not_after),
                left(not_after)
            ),
            CertFacet::Parked { not_after } if es => format!(
                "Certificado: renovación aplazada; válido hasta {}{}",
                until(not_after),
                left(not_after)
            ),
            CertFacet::Parked { not_after } => format!(
                "Certificate: renewal postponed; valid until {}{}",
                until(not_after),
                left(not_after)
            ),
            CertFacet::Superseded => tr(
                "Certificate: replaced by the server; ask for a new invitation",
                "Сертификат: заменён сервером; попросите новое приглашение",
            )
            .into(),
            CertFacet::Expired { not_after } if ru => format!(
                "Сертификат: истёк {}; попросите новое приглашение",
                until(not_after)
            ),
            CertFacet::Expired { not_after } if es => format!(
                "Certificado: caducó el {}; pida una invitación nueva",
                until(not_after)
            ),
            CertFacet::Expired { not_after } => format!(
                "Certificate: expired at {}; ask for a new invitation",
                until(not_after)
            ),
            CertFacet::NotYetValid => tr(
                "Certificate: not valid yet; check the Mac's date and time",
                "Сертификат: ещё не действует; проверьте дату и время на Mac",
            )
            .into(),
        }
    }
}
