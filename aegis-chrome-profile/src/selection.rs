use super::{chrome_stable, BrowserProfileId, ChromeProfile};

/// Resolve the authenticated selection for a wire builder. Older bundles
/// carry no ID and keep the only measured entry. An explicit unknown ID must
/// fail before any connector or packet builder can silently use Chrome 157.
pub fn profile_for_selection(
    selected_id: Option<&str>,
) -> Result<&'static ChromeProfile, &'static str> {
    let result = match selected_id {
        None => Ok(chrome_stable()),
        Some(id) => BrowserProfileId::parse(id)
            .map(|selected| selected.profile())
            .ok_or("unsupported browser profile identity"),
    };
    let (decision, reason) = match (&result, selected_id) {
        (Ok(_), None) => (
            aegis_explain::Decision::Selected,
            aegis_explain::Reason::LegacyCatalog,
        ),
        (Ok(_), Some(_)) => (
            aegis_explain::Decision::Selected,
            aegis_explain::Reason::SignedCatalog,
        ),
        (Err(_), _) => (
            aegis_explain::Decision::Rejected,
            aegis_explain::Reason::UnknownProfile,
        ),
    };
    aegis_explain::emit(
        aegis_explain::Module::BrowserProfile,
        decision,
        reason,
        aegis_explain::Metrics {
            count: result.as_ref().map_or(0, |p| p.user_agent.major as usize),
            ..aegis_explain::Metrics::default()
        },
    );
    result
}
