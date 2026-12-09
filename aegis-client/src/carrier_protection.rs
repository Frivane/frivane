//! Local dial policy refusals are terminal, even inside transport wrappers.
//! A remote carrier rejection with the same IO kind is not a local dial refusal.
pub(crate) fn refused(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<crate::carrier_session::DialFailure>()
            .is_some_and(|dial| dial.io().kind() == std::io::ErrorKind::PermissionDenied)
    })
}

#[cfg(test)]
mod tests {
    use crate::carrier_session::{
        classify_carrier_failure, CarrierUnavailable, Decision, DialFailure,
    };

    #[test]
    fn protected_socket_refusal_stops_before_another_carrier_or_server() {
        for wrapped in [false, true] {
            let error: anyhow::Error =
                DialFailure::new(std::io::ErrorKind::PermissionDenied.into()).into();
            let error = if wrapped {
                CarrierUnavailable::new(error).into()
            } else {
                error
            };
            assert_eq!(classify_carrier_failure(&error), Decision::Stop);
        }
        let error = DialFailure::new(std::io::ErrorKind::ConnectionRefused.into()).into();
        assert!(matches!(
            classify_carrier_failure(&error),
            Decision::Switch(_)
        ));
    }

    #[test]
    fn remote_carrier_permission_refusal_can_try_the_next_carrier() {
        let error = CarrierUnavailable::new(
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "web carrier rejected")
                .into(),
        )
        .into();
        assert!(matches!(
            classify_carrier_failure(&error),
            Decision::Switch(_)
        ));
    }
}
