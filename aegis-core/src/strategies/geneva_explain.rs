//! Объяснение direct-Geneva без адресов и текста программы.
use aegis_explain::{emit, Decision, Metrics, Module, Reason};

pub(super) fn unavailable() {
    emit(
        Module::Geneva,
        Decision::Skipped,
        Reason::NotConfigured,
        Metrics::default(),
    );
}

pub(super) struct Attempt {
    count: usize,
    finished: bool,
}
impl Attempt {
    pub(super) fn new(count: usize) -> Self {
        emit(
            Module::Geneva,
            Decision::Prepared,
            Reason::PathValidated,
            Metrics {
                count,
                ..Metrics::default()
            },
        );
        Self {
            count,
            finished: false,
        }
    }
    pub(super) fn finish(&mut self, success: bool) {
        self.finished = true;
        emit(
            Module::Geneva,
            if success {
                Decision::Applied
            } else {
                Decision::Rejected
            },
            if success {
                Reason::PathValidated
            } else {
                Reason::DriverRefused
            },
            Metrics {
                count: self.count,
                ..Metrics::default()
            },
        );
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if !self.finished {
            emit(
                Module::Geneva,
                Decision::Rejected,
                Reason::SendIncomplete,
                Metrics {
                    count: self.count,
                    ..Metrics::default()
                },
            );
        }
    }
}
