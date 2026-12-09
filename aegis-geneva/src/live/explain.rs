//! Первое срабатывание правила в каждом направлении данного экземпляра потока.
//! Номер flow локален процессу и не сохраняется; DSL и tuple не передаются.
use crate::packet::model::Direction;
use aegis_explain::{emit, Decision, Metrics, Module, Reason};
use std::{
    collections::BTreeSet,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT_FLOW: AtomicU64 = AtomicU64::new(1);

pub(super) struct Prepared {
    pub frames: Vec<Vec<u8>>,
    pub matched: Vec<usize>,
}

#[derive(Default)]
pub(super) struct Forest {
    flow: u64,
    seen: BTreeSet<(bool, usize)>,
    missed: [bool; 2],
}
impl Forest {
    pub(super) fn record(&mut self, prepared: &Prepared, direction: Direction) {
        if !aegis_explain::enabled() {
            return;
        }
        if self.flow == 0 {
            self.flow = NEXT_FLOW.fetch_add(1, Ordering::Relaxed);
        }
        let outbound = direction == Direction::Outbound;
        let metrics = Metrics {
            flow: self.flow,
            outbound,
            count: prepared.frames.len(),
            bytes: prepared.frames.iter().map(Vec::len).sum(),
            ..Metrics::default()
        };
        if prepared.matched.is_empty() {
            if !std::mem::replace(&mut self.missed[usize::from(outbound)], true) {
                emit(
                    Module::Geneva,
                    Decision::Skipped,
                    Reason::TriggerMiss,
                    metrics,
                );
            }
        } else {
            for &index in &prepared.matched {
                if self.seen.insert((outbound, index)) {
                    emit(
                        Module::Geneva,
                        Decision::Prepared,
                        Reason::TriggerMatched,
                        Metrics { index, ..metrics },
                    );
                }
            }
        }
    }
}
