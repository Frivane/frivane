//! Сверка ревизий между серверами группы, без главного сервера.
//!
//! Сервер подключается к соседу как обычное устройство: через тот же
//! носитель и внутренний TLS, своим ключом из подписанного списка (роль
//! `server`). Сосед, узнав такой ключ, ведёт только этот обмен. Каждая сторона
//! отправляет свою ревизию, подписанный список и места, а принимает чужое
//! только по тем же правилам, что и от владельца: подпись, срок, граница.
use super::signed::MAX_DOCUMENT_BYTES;
use super::slots::SlotBook;
use super::state::{Accepted, SharedState};
use super::{Error, Result};
use std::future::Future;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAGIC: &[u8] = b"AEGIS-GROUP-SYNC-V1\0";
const MAX_SLOTS_BYTES: usize = 256 * 1024;
/// Сколько сервер после старта ждёт соседей, прежде чем пускать устройства.
pub const STARTUP_SYNC_BUDGET: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncRole {
    /// Тот, кто подключился (клиент внутреннего TLS): пишет первым.
    Initiator,
    /// Тот, к кому подключились: сначала читает.
    Responder,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Ревизия соседа, если его список прошёл проверку подписи.
    pub peer_revision: Option<u64>,
    /// Ревизия соседа новее, и она принята здесь.
    pub adopted: bool,
    pub bindings_added: usize,
    pub burned: usize,
}

impl SyncReport {
    /// Нужно ли сохранить состояние на диск.
    pub fn changed(&self) -> bool {
        self.adopted || self.bindings_added > 0 || self.burned > 0
    }
}

struct Offer {
    group: [u8; 32],
    list: Vec<u8>,
    slots: Vec<u8>,
}

fn our_offer(state: &SharedState) -> Result<Offer> {
    let state = state
        .read()
        .map_err(|_| Error::Store("group_state_poisoned"))?;
    let group = hex::decode(state.group_id().as_str())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::Format)?;
    Ok(Offer {
        group,
        list: state.list().map(|v| v.bytes().to_vec()).unwrap_or_default(),
        slots: serde_json::to_vec(&state.slots().shared()).map_err(|_| Error::Format)?,
    })
}

async fn write_offer<S: AsyncWrite + Unpin>(stream: &mut S, offer: &Offer) -> Result<()> {
    let mut frame = Vec::with_capacity(MAGIC.len() + 40 + offer.list.len() + offer.slots.len());
    frame.extend_from_slice(MAGIC);
    frame.extend_from_slice(&offer.group);
    for part in [&offer.list, &offer.slots] {
        frame.extend_from_slice(
            &u32::try_from(part.len())
                .map_err(|_| Error::Limit)?
                .to_be_bytes(),
        );
        frame.extend_from_slice(part);
    }
    stream
        .write_all(&frame)
        .await
        .map_err(|_| Error::Protocol)?;
    stream.flush().await.map_err(|_| Error::Protocol)
}

async fn read_part<S: AsyncRead + Unpin>(stream: &mut S, limit: usize) -> Result<Vec<u8>> {
    let length = stream.read_u32().await.map_err(|_| Error::Protocol)? as usize;
    if length > limit {
        return Err(Error::Limit);
    }
    let mut part = vec![0; length];
    stream
        .read_exact(&mut part)
        .await
        .map_err(|_| Error::Protocol)?;
    Ok(part)
}

async fn read_offer<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Offer> {
    let mut head = [0u8; MAGIC.len() + 32];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|_| Error::Protocol)?;
    if &head[..MAGIC.len()] != MAGIC {
        return Err(Error::Protocol);
    }
    let group = head[MAGIC.len()..]
        .try_into()
        .map_err(|_| Error::Protocol)?;
    let list = read_part(stream, MAX_DOCUMENT_BYTES).await?;
    let slots = read_part(stream, MAX_SLOTS_BYTES).await?;
    Ok(Offer { group, list, slots })
}

/// Один обмен по уже установленному внутреннему TLS. Время ограничивает
/// вызывающий. Сохранить состояние нужно, если [`SyncReport::changed`].
pub async fn sync<S>(
    stream: &mut S,
    state: &SharedState,
    role: SyncRole,
    now: u64,
) -> Result<SyncReport>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ours = our_offer(state)?;
    let theirs = match role {
        SyncRole::Initiator => {
            write_offer(stream, &ours).await?;
            read_offer(stream).await?
        }
        SyncRole::Responder => {
            let theirs = read_offer(stream).await?;
            write_offer(stream, &ours).await?;
            theirs
        }
    };
    if theirs.group != ours.group {
        return Err(Error::Group);
    }
    let remote_slots: SlotBook =
        serde_json::from_slice(&theirs.slots).map_err(|_| Error::Format)?;
    remote_slots.check()?;
    let mut state = state
        .write()
        .map_err(|_| Error::Store("group_state_poisoned"))?;
    let mut report = SyncReport::default();
    if !theirs.list.is_empty() {
        match state.accept(&theirs.list, now) {
            Ok(accepted) => {
                report.adopted = accepted == Accepted::New;
                report.peer_revision = Some(state.revision());
            }
            // Сосед отстал или его копия истекла: он заберёт нашу со своей стороны.
            Err(Error::Stale | Error::Expired | Error::NotYetValid) => {
                report.peer_revision = super::signed::verify(&theirs.list, state.owner())
                    .ok()
                    .map(|v| v.list().revision);
            }
            Err(error) => return Err(error),
        }
    }
    let (added, burned) = state.merge_slots(&remote_slots, now);
    report.bindings_added = added;
    report.burned = burned;
    Ok(report)
}

/// После старта: до `budget` спрашивать всех соседей из своего списка, потом
/// вернуть итоги. Без соседей или без списка возвращается сразу.
pub async fn startup_sync<S, F, Fut>(
    state: &SharedState,
    self_id: &str,
    dial: F,
    budget: Duration,
    now: impl Fn() -> u64,
) -> Vec<(String, Result<SyncReport>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(String) -> Fut,
    Fut: Future<Output = std::io::Result<S>>,
{
    let neighbors: Vec<String> = match state.read() {
        Ok(state) => state
            .list()
            .map(|v| {
                v.list()
                    .neighbors(self_id)
                    .map(|e| e.device_id.clone())
                    .collect()
            })
            .unwrap_or_default(),
        Err(_) => return Vec::new(),
    };
    let attempts = neighbors.into_iter().map(|id| {
        let dialing = dial(id.clone());
        let now = &now;
        async move {
            let result = tokio::time::timeout(budget, async {
                let mut stream = dialing.await.map_err(|_| Error::Protocol)?;
                sync(&mut stream, state, SyncRole::Initiator, now()).await
            })
            .await
            .unwrap_or(Err(Error::Protocol));
            (id, result)
        }
    });
    futures::future::join_all(attempts).await
}
