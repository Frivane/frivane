//! Отмена сессии не должна отделять её медиаработник от владельца.

pub(super) struct AbortOnDrop(tokio::task::AbortHandle);

impl AbortOnDrop {
    pub(super) fn new<T>(worker: &tokio::task::JoinHandle<T>) -> Self {
        Self(worker.abort_handle())
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests;
