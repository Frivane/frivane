//! Protection handed to another installed version, which may be older.
//! Only [`Layer::HANDOVER`] stays: an older build cannot see filters on a
//! layer it does not know, so its start, disconnect and uninstall would
//! fail on the sublayer and keep the computer offline (review r3, N1).
use super::*;

/// Arm persistent protection for `executable` on the layers every build
/// knows, and confirm that no filter of this provider is left elsewhere.
pub fn hand_over(executable: &Path, controls: &[SocketAddr]) -> io::Result<usize> {
    let count = install_with_identity(
        executable,
        controls,
        None,
        PROVIDER,
        SUBLAYER,
        &Layer::HANDOVER,
    )?;
    let left = outside(&Engine::open()?, PROVIDER, &Layer::HANDOVER)?;
    if left != 0 {
        return Err(io::Error::other(format!(
            "{left} AEGIS filters stayed outside the layers every version knows"
        )));
    }
    Ok(count)
}

/// Filters of `provider` on planned layers outside `kept`.
fn outside(engine: &Engine, provider: GUID, kept: &[Layer]) -> io::Result<usize> {
    let mut count = 0;
    for layer in Layer::ALL.into_iter().filter(|layer| !kept.contains(layer)) {
        count += enumerate_layer(engine, provider, guid(layer))?.len();
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a build that knows only `known` does before it installs or
    /// disconnects: delete its filters there, then the sublayer.
    fn earlier_build_removes(provider: GUID, sublayer: GUID, known: &[Layer]) -> io::Result<()> {
        let engine = Engine::open()?;
        let transaction = Transaction::new(&engine, "earlier_build")?;
        for layer in known {
            for id in enumerate_layer(&engine, provider, guid(*layer))? {
                check(unsafe { FwpmFilterDeleteById0(engine.0, id) })?;
            }
        }
        check(unsafe { FwpmSubLayerDeleteByKey0(engine.0, &sublayer) })?;
        check(unsafe { FwpmProviderDeleteByKey0(engine.0, &provider) })?;
        transaction.commit()
    }

    #[test]
    #[ignore = "administrator; separate WFP provider scoped to the test EXE"]
    fn an_earlier_build_can_lift_handed_over_protection() {
        let exe = std::env::current_exe().unwrap();
        let relays = ["198.51.100.7:443".parse().unwrap()];
        let provider = GUID::from_u128(rand::random());
        let sublayer = GUID::from_u128(rand::random());
        let full =
            || install_with_identity(&exe, &relays, Some(&exe), provider, sublayer, &Layer::ALL);
        let result = (|| -> io::Result<()> {
            // The defect: with the full plan in place an earlier build fails.
            full()?;
            let error = earlier_build_removes(provider, sublayer, &Layer::HANDOVER).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(FWP_E_IN_USE));
            // Handed over: nothing outside the common layers, and the same
            // earlier build lifts the block and its sublayer.
            full()?;
            install_with_identity(
                &exe,
                &relays,
                Some(&exe),
                provider,
                sublayer,
                &Layer::HANDOVER,
            )?;
            let engine = Engine::open()?;
            assert_eq!(outside(&engine, provider, &Layer::HANDOVER)?, 0);
            let blocks = Layer::HANDOVER
                .into_iter()
                .map(|layer| enumerate_layer(&engine, provider, guid(layer)).map(|ids| ids.len()))
                .collect::<io::Result<Vec<_>>>()?;
            assert!(blocks.iter().all(|count| *count > 0), "{blocks:?}");
            drop(engine);
            earlier_build_removes(provider, sublayer, &Layer::HANDOVER)?;
            assert_eq!(inspect_identity(provider, None)?.persistent_filters, 0);
            Ok(())
        })();
        let _ = disconnect_identity(provider, sublayer);
        result.unwrap();
    }
}
