/// Bounded setup marks for the loopback bench. Production builds omit this.
/// Sixty-four names are enough for one establishment; nothing past that is kept.
#[cfg(test)]
pub(crate) mod phase_marks {
    use std::sync::Mutex;
    use std::time::Instant;

    const CAP: usize = 64;
    static START: Mutex<Option<Instant>> = Mutex::new(None);
    static MARKS: Mutex<Vec<(&'static str, u128)>> = Mutex::new(Vec::new());

    tokio::task_local! {
        static EPOCH: u64;
    }

    struct EpochSlot {
        start: Option<Instant>,
        marks: Vec<(&'static str, u128)>,
    }

    /// One establishment's marks. The process-global log is shared by every
    /// carrier test, so a parallel `begin` would erase a flow that is still
    /// being read. A flow that allocates an epoch keeps its own slot.
    static EPOCHS: Mutex<Vec<Option<EpochSlot>>> = Mutex::new(Vec::new());

    pub(crate) fn record(marks: &mut Vec<(&'static str, u128)>, name: &'static str, us: u128) {
        if marks.len() < CAP {
            marks.push((name, us));
        }
    }

    pub(crate) fn alloc_epoch() -> u64 {
        let Ok(mut epochs) = EPOCHS.lock() else {
            return 0;
        };
        epochs.push(Some(EpochSlot {
            start: None,
            marks: Vec::new(),
        }));
        epochs.len() as u64
    }

    pub(crate) async fn within<T>(epoch: u64, fut: impl std::future::Future<Output = T>) -> T {
        EPOCH.scope(epoch, fut).await
    }

    fn epoch_slot(reset: bool, name: Option<&'static str>) {
        let Ok(epoch) = EPOCH.try_with(|epoch| *epoch) else {
            return;
        };
        if epoch == 0 {
            return;
        }
        let Ok(mut epochs) = EPOCHS.lock() else {
            return;
        };
        let Some(slot) = epochs.get_mut(epoch as usize - 1).and_then(Option::as_mut) else {
            return;
        };
        if reset {
            slot.start = Some(Instant::now());
            slot.marks.clear();
            return;
        }
        let (Some(name), Some(start)) = (name, slot.start) else {
            return;
        };
        let us = start.elapsed().as_micros();
        record(&mut slot.marks, name, us);
    }

    pub(crate) fn begin() {
        if let Ok(mut start) = START.lock() {
            *start = Some(Instant::now());
        }
        if let Ok(mut marks) = MARKS.lock() {
            marks.clear();
        }
        epoch_slot(true, None);
    }

    pub(crate) fn clear() {
        if let Ok(mut start) = START.lock() {
            *start = None;
        }
        if let Ok(mut marks) = MARKS.lock() {
            marks.clear();
        }
    }

    pub(crate) fn stamp(name: &'static str) {
        let Some(start) = START.lock().ok().and_then(|guard| *guard) else {
            epoch_slot(false, Some(name));
            return;
        };
        let us = start.elapsed().as_micros();
        if let Ok(mut marks) = MARKS.lock() {
            record(&mut marks, name, us);
        }
        epoch_slot(false, Some(name));
    }

    pub(crate) fn marks() -> Vec<(&'static str, u128)> {
        MARKS.lock().map(|marks| marks.clone()).unwrap_or_default()
    }

    pub(crate) fn take(epoch: u64) -> Vec<(&'static str, u128)> {
        if epoch == 0 {
            return Vec::new();
        }
        EPOCHS
            .lock()
            .ok()
            .and_then(|mut epochs| {
                epochs
                    .get_mut(epoch as usize - 1)
                    .and_then(|slot| slot.take())
            })
            .map(|slot| slot.marks)
            .unwrap_or_default()
    }

    #[test]
    fn record_keeps_sixty_four_marks_in_order() {
        let mut marks = Vec::new();
        for i in 0..100u128 {
            record(&mut marks, "tcp", i);
        }
        assert_eq!(marks.len(), 64);
        assert_eq!(marks[0], ("tcp", 0));
        assert_eq!(marks[63], ("tcp", 63));
        assert!(marks.windows(2).all(|pair| pair[0].1 <= pair[1].1));
    }
}
