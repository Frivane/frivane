//! DNS of a session whose UDP runs over enrolled QUIC.
//!
//! There every UDP flow is a QUIC connection of its own: seven round trips
//! before the first answer (address validation, outer TLS, H3 settings, the
//! CONNECT, inner TLS, the Open), and one of the relay's few concurrent
//! handshakes while they last. The engine's own DNS needs neither: all of it
//! goes to the one resolver the signed bundle names, for the engine itself.
//! So one framed UDP channel to that resolver is opened ahead of the first
//! question and kept, and every question is one exchange on it. Application
//! flows are not touched: each keeps its own connection.
//!
//! A question travels under an ID drawn here, unique among the open ones,
//! and its answer must match that ID and the question itself
//! (`is_valid_relay_response`) before the caller gets it under its own ID.
//! An answer under the ID of an open question that does not match fails that
//! question at once, as it did on a channel of its own, and no other.
//!
//! The relay's socket to the resolver now outlives one question, so what one
//! port gives a blind forger is bounded: a channel is replaced after
//! `MAX_AGE` or `MAX_ASKED`, and at once at the `MAX_STRAYS`th stray. Every
//! answer that did not match is a stray, except one for each copy of a
//! question still unanswered when the question went (`Channel::late`), under
//! that question's ID. A forger who does not know the IDs has no such excuse.
//!
//! A question the resolver leaves unanswered says nothing about the channel,
//! which its neighbours still use. So when nothing at all came back since a
//! question was sent, its first resend goes with a probe: a question every
//! resolver answers from its own memory. Only if that too stays unanswered
//! for `PROBE_WAIT`, and no other answer arrives, is the channel replaced.
//!
//! DNS questions are idempotent and are the only thing ever sent twice here:
//! one the resolver left unanswered, the probe, and those open when their
//! channel ended.
use super::{web::Lane, *};
use aegis_core::dns_response::is_valid_relay_response;
use std::{collections::HashMap, sync::Weak};
use tokio::{
    io::{ReadHalf, WriteHalf},
    sync::oneshot,
    time::Instant,
};

/// Questions open at once: the signed bundle admits at most 512 flows.
const MAX_OPEN: usize = 512;
/// How long a channel takes new questions.
const MAX_AGE: Duration = Duration::from_secs(300);
/// How many questions a channel takes.
const MAX_ASKED: u32 = 2_000;
/// Strays that end a channel.
const MAX_STRAYS: u32 = 16;
/// A question without an answer is sent again after each of these.
const RESEND: [Duration; 2] = [Duration::from_secs(1), Duration::from_millis(2_500)];
/// A channel that answers neither a probe, sent twice, nor anything else for
/// this long is gone. With the first of `RESEND` it is replaced 2.5 s after
/// the question it left unanswered.
const PROBE_WAIT: Duration = Duration::from_millis(1_500);
/// IDs remembered for late answers; a channel with this many is worn.
const MAX_LATE: usize = 4_096;
/// Writing one question may wait for the channel's window this long.
const WRITE_BUDGET: Duration = Duration::from_secs(2);
/// The pause before a channel nobody asked for is opened again, and what it
/// grows to while none answers. A question without a channel opens one at once.
const REOPEN: Duration = Duration::from_secs(1);
const REOPEN_MAX: Duration = Duration::from_secs(60);

/// The questions' way to the channel of `target`.
pub(super) struct DnsLane {
    target: SocketAddr,
    budget: Duration,
    questions: mpsc::Sender<Question>,
}

struct Question {
    query: Vec<u8>,
    answer: oneshot::Sender<io::Result<Vec<u8>>>,
}

impl DnsLane {
    /// Whether `query` goes here: to the engine's resolver, and a question
    /// whose answer can be told from others.
    pub(super) fn serves(&self, target: &ConnectTarget, query: &[u8]) -> bool {
        // An answer without records matches exactly the query it is made of.
        let mut answer = query.to_vec();
        if let Some(flags) = answer.get_mut(2) {
            *flags |= 0x80;
        }
        is_valid_relay_response(query, &answer)
            && target.port == self.target.port()
            && target
                .host
                .parse()
                .is_ok_and(|host: std::net::IpAddr| host == self.target.ip())
    }

    /// The resolver's answer to `query`, within the budget of one open and
    /// one exchange, as a channel of its own would have.
    pub(super) async fn ask(&self, query: &[u8]) -> anyhow::Result<Vec<u8>> {
        let (answer, answered) = oneshot::channel();
        self.questions
            .try_send(Question {
                query: query.to_vec(),
                answer,
            })
            .map_err(|_| denied())?;
        match tokio::time::timeout(self.budget * 2, answered).await {
            Ok(Ok(answer)) => Ok(answer?),
            Ok(Err(_)) => Err(denied().into()),
            Err(_) => Err(timed_out().into()),
        }
    }
}

impl HeldRelayServices {
    /// Open and keep the DNS channel to `upstream` until the returned guard
    /// drops or the gate stops. Nothing where no UDP of this session goes
    /// over QUIC: a pooled HTTP/2 stream is as quick as it gets there.
    pub(crate) fn keep_dns(
        self: &Arc<Self>,
        upstream: SocketAddr,
    ) -> io::Result<Option<AbortOnDrop>> {
        if self.udp_routes.is_none() || !self.crypto.udp_routing_enabled() {
            return Ok(None);
        }
        let budget = self.crypto.connect_timeout();
        let (questions, asked) = mpsc::channel(MAX_OPEN);
        let services = Arc::downgrade(self);
        let open = move || open(services.clone(), upstream);
        let task = self.gate.spawn(keep(asked, budget, open))?;
        self.dns
            .set(DnsLane {
                target: upstream,
                budget,
                questions,
            })
            .map_err(|_| denied())?;
        Ok(Some(task))
    }
}

/// One channel over the session's UDP plan: framed on QUIC, or the HTTP/2
/// stream the plan falls back to.
async fn open(services: Weak<HeldRelayServices>, upstream: SocketAddr) -> io::Result<Channel> {
    let services = services.upgrade().ok_or_else(denied)?;
    services.live()?;
    let trace = OpenTrace::start(&services.limiter);
    let opened = services
        .open_udp_traced(upstream.ip().to_string(), upstream.port(), Lane::Dns)
        .await;
    match opened {
        Ok((inner, guard, live)) => {
            trace.done(Outcome::Ok);
            let lease = (services.bridge.clone(), services.lease.clone());
            let live_now = move || matches!(lease.0.clock_ns(), Ok(now) if lease.1.active_at(now));
            Ok(Channel::new(inner, guard, live, Box::new(live_now)))
        }
        Err((error, outcome)) => {
            trace.done(outcome);
            Err(error)
        }
    }
}

type Frame = (ReadHalf<Inner>, io::Result<Option<Vec<u8>>>);
type NextFrame = Pin<Box<dyn Future<Output = Frame> + Send>>;

fn next_frame(mut reader: ReadHalf<Inner>) -> NextFrame {
    Box::pin(async move {
        let frame = secure_channel::datagram::read(&mut reader).await;
        (reader, frame)
    })
}

/// An open channel to the resolver. Its place under the live cap and its
/// carrier's permission drop with it.
struct Channel {
    frame: NextFrame,
    writer: WriteHalf<Inner>,
    guard: CarrierGuard,
    cleanup: Option<Arc<aegis_core::carrier_runtime::ShapingCleanupOwner>>,
    live_now: Box<dyn Fn() -> bool + Send + Sync>,
    _live: LiveFlow,
    opened: Instant,
    asked: u32,
    // By ID: copies sent here of questions that are gone, not yet answered.
    late: HashMap<u16, u32>,
    strays: u32,
    last_answer: Instant,
    probe: Option<Probe>,
}

/// The root's name servers, asked to learn whether the channel still works.
struct Probe {
    id: u16,
    query: Vec<u8>,
    sent: Instant,
    copies: u32,
}

impl Probe {
    fn new(id: u16) -> Self {
        // One question, recursion desired: `. IN NS`.
        let mut query = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1];
        query[..2].copy_from_slice(&id.to_be_bytes());
        Self {
            id,
            query,
            sent: Instant::now(),
            copies: 1,
        }
    }

    /// When it is sent again, and then when the channel is given up.
    fn due(&self) -> Instant {
        self.sent + PROBE_WAIT / if self.copies == 1 { 2 } else { 1 }
    }
}

impl Channel {
    fn new(
        inner: Inner,
        guard: CarrierGuard,
        live: LiveFlow,
        live_now: Box<dyn Fn() -> bool + Send + Sync>,
    ) -> Self {
        let cleanup = inner.cleanup_handle();
        let (reader, writer) = tokio::io::split(inner);
        let now = Instant::now();
        Self {
            frame: next_frame(reader),
            writer,
            guard,
            cleanup,
            live_now,
            _live: live,
            opened: now,
            asked: 0,
            late: HashMap::new(),
            strays: 0,
            last_answer: now,
            probe: None,
        }
    }

    /// `copies` sent under `id` may still be answered, with no question left.
    fn forget(&mut self, id: u16, copies: u32) {
        if copies > 0 {
            *self.late.entry(id).or_default() += copies;
        }
    }

    /// An answer that matched no question under `id`; false once the channel
    /// brought too many.
    fn stray(&mut self, id: Option<u16>) -> bool {
        if let Some((id, copies)) = id.and_then(|id| self.late.get_mut(&id).map(|n| (id, n))) {
            *copies -= 1;
            if *copies == 0 {
                self.late.remove(&id);
            }
            return true;
        }
        self.strays += 1;
        self.strays < MAX_STRAYS
    }

    /// Send the probe that is due; false once it went unanswered too long.
    async fn check(&mut self) -> bool {
        let Some(probe) = &mut self.probe else {
            return true;
        };
        if probe.due() > Instant::now() {
            return true;
        }
        if self.last_answer >= probe.sent {
            let (id, copies) = (probe.id, probe.copies);
            self.probe = None;
            self.forget(id, copies);
            return true;
        }
        if probe.copies > 1 {
            return false;
        }
        probe.copies += 1;
        let query = probe.query.clone();
        self.send(&query).await
    }

    /// The next answer, or None once the channel ended. Cancelling it loses
    /// nothing: a frame half read stays with the channel.
    async fn next(&mut self) -> Option<Vec<u8>> {
        tokio::select! {
            (reader, frame) = &mut self.frame => {
                self.frame = next_frame(reader);
                frame.ok().flatten()
            }
            () = self.guard.ended() => None,
        }
    }

    /// Send `query`, unless the session's lease is over or the channel is.
    async fn send(&mut self, query: &[u8]) -> bool {
        if !(self.live_now)() {
            return false;
        }
        let write = secure_channel::datagram::write(&mut self.writer, query);
        let sent = matches!(tokio::time::timeout(WRITE_BUDGET, write).await, Ok(Ok(())));
        if sent {
            self.asked += 1;
            if let Some(learner) = self.guard.udp_learner() {
                learner.accepted_sent();
            }
        }
        sent
    }

    fn worn(&self) -> bool {
        self.asked >= MAX_ASKED || self.late.len() >= MAX_LATE || self.opened.elapsed() >= MAX_AGE
    }

    async fn close(self) {
        let cleanup = self.cleanup.clone();
        drop(self);
        let _ = crate::authorized_stream::join_cleanup(cleanup).await;
    }
}

/// A question on its way. `query` carries the ID it has on the channel.
struct Open {
    query: Vec<u8>,
    id: [u8; 2],
    answer: oneshot::Sender<io::Result<Vec<u8>>>,
    /// First sent on the channel that holds it now; None before that.
    sent: Option<Instant>,
    resent: usize,
}

impl Open {
    /// Copies of it sent on the channel that holds it.
    fn copies(&self) -> u32 {
        self.sent.map_or(0, |_| self.resent as u32 + 1)
    }

    fn next_due(&self, budget: Duration) -> Option<Instant> {
        let wait = RESEND.get(self.resent).copied().unwrap_or(budget);
        self.sent.map(|sent| sent + wait.min(budget))
    }
}

/// An ID no question has, and no answer still due on `channel`.
fn unused_id(open: &HashMap<u16, Open>, channel: Option<&Channel>) -> u16 {
    loop {
        // SAFETY: arc4random takes no argument and always succeeds.
        let id = unsafe { libc::arc4random() } as u16;
        let held = channel.is_some_and(|channel| {
            let probe = channel.probe.as_ref();
            channel.late.contains_key(&id) || probe.is_some_and(|probe| probe.id == id)
        });
        if !held && !open.contains_key(&id) {
            return id;
        }
    }
}

/// Drop the questions whose callers are gone.
fn retire(open: &mut HashMap<u16, Open>, channel: &mut Option<Channel>) {
    open.retain(|id, question| {
        let gone = question.answer.is_closed();
        if let Some(channel) = channel.as_mut().filter(|_| gone) {
            channel.forget(*id, question.copies());
        }
        !gone
    });
}

type Opening = Pin<Box<dyn Future<Output = io::Result<Channel>> + Send>>;

/// Keep one channel from `open` and carry every question of `asked` on it.
/// It ends with the session's services, which hold the other end of `asked`.
async fn keep<F>(mut asked: mpsc::Receiver<Question>, budget: Duration, mut open: impl FnMut() -> F)
where
    F: Future<Output = io::Result<Channel>> + Send + 'static,
{
    let mut questions: HashMap<u16, Open> = HashMap::new();
    let mut channel: Option<Channel> = None;
    let mut opening: Option<Opening> = Some(Box::pin(open()));
    let mut pause = REOPEN;
    let mut reopen_at = Instant::now();
    loop {
        let wake = questions
            .values()
            .filter_map(|question| question.next_due(budget))
            .chain((channel.is_none() && opening.is_none()).then_some(reopen_at))
            .chain(
                channel
                    .iter()
                    .filter_map(|held| held.probe.as_ref().map(Probe::due)),
            )
            .chain(
                channel
                    .as_ref()
                    .filter(|_| opening.is_none())
                    .map(|channel| (channel.opened + MAX_AGE).max(reopen_at)),
            )
            .min()
            .unwrap_or_else(|| Instant::now() + MAX_AGE);
        let mut lost = false;
        tokio::select! {
            question = asked.recv() => {
                let Some(Question { mut query, answer }) = question else {
                    return;
                };
                let Some(id) = query.first_chunk::<2>().copied() else {
                    let _ = answer.send(Err(denied()));
                    continue;
                };
                retire(&mut questions, &mut channel);
                if questions.len() >= MAX_OPEN {
                    let _ = answer.send(Err(denied()));
                    continue;
                }
                let own = unused_id(&questions, channel.as_ref());
                query[..2].copy_from_slice(&own.to_be_bytes());
                let mut question = Open { query, id, answer, sent: None, resent: 0 };
                if let Some(channel) = &mut channel {
                    question.sent = Some(Instant::now());
                    lost = !channel.send(&question.query).await;
                }
                questions.insert(own, question);
            }
            opened = async { opening.as_mut().expect("opening").await }, if opening.is_some() => {
                opening = None;
                match opened {
                    Ok(next) => {
                        if let Some(old) = channel.replace(next) {
                            old.close().await;
                        }
                        // What the old one, or none, left open goes on this.
                        let next = channel.as_mut().expect("just opened");
                        for question in questions.values_mut() {
                            question.sent = Some(Instant::now());
                            question.resent = 0;
                            if !next.send(&question.query).await {
                                lost = true;
                                break;
                            }
                        }
                    }
                    Err(error) => {
                        reopen_at = Instant::now() + pause;
                        pause = (pause * 2).min(REOPEN_MAX);
                        // Their own budget is spent; a worn channel still serves.
                        if channel.is_none() {
                            for (_, question) in questions.drain() {
                                let _ = question.answer.send(Err(error.kind().into()));
                            }
                        }
                    }
                }
            }
            answer = async { channel.as_mut().expect("channel").next().await }, if channel.is_some() => {
                match answer {
                    Some(answer) => {
                        pause = REOPEN;
                        let channel = channel.as_mut().expect("channel");
                        lost = !take(channel, &mut questions, answer);
                    }
                    None => lost = true,
                }
            }
            () = tokio::time::sleep_until(wake) => {
                let now = Instant::now();
                retire(&mut questions, &mut channel);
                let due: Vec<u16> = questions
                    .iter()
                    .filter(|(_, question)| question.next_due(budget).is_some_and(|due| due <= now))
                    .map(|(id, _)| *id)
                    .collect();
                for id in due {
                    let question = questions.get_mut(&id).expect("listed");
                    if question.resent == RESEND.len() {
                        let question = questions.remove(&id).expect("listed");
                        if let Some(channel) = &mut channel {
                            channel.forget(id, question.copies());
                        }
                        let _ = question.answer.send(Err(timed_out()));
                        continue;
                    }
                    question.resent += 1;
                    let Some(held) = &mut channel else { continue };
                    let quiet = question.sent.is_some_and(|sent| held.last_answer < sent);
                    let mut sent = held.send(&question.query).await;
                    if sent && quiet && held.probe.is_none() {
                        let probe = Probe::new(unused_id(&questions, Some(&*held)));
                        sent = held.send(&probe.query).await;
                        held.probe = Some(probe);
                    }
                    if !sent {
                        lost = true;
                        break;
                    }
                }
                if let Some(held) = channel.as_mut().filter(|_| !lost) {
                    lost = !held.check().await;
                }
                if channel.is_none() && opening.is_none() && now >= reopen_at {
                    opening = Some(Box::pin(open()));
                }
            }
        }
        if lost {
            if let Some(old) = channel.take() {
                crate::apple::log_code("dns_channel", "lost");
                reopen_at = Instant::now() + pause;
                pause = (pause * 2).min(REOPEN_MAX);
                old.close().await;
            }
            for question in questions.values_mut() {
                question.sent = None;
            }
        }
        let worn = channel.as_ref().is_some_and(Channel::worn);
        let wanted = channel.is_none() && !questions.is_empty();
        if opening.is_none() && (wanted || worn && Instant::now() >= reopen_at) {
            opening = Some(Box::pin(open()));
        }
    }
}

/// Hand `answer` to its question, or fail that question with an answer it
/// does not match; false once the channel brought too many strays.
fn take(channel: &mut Channel, questions: &mut HashMap<u16, Open>, mut answer: Vec<u8>) -> bool {
    let id = answer.first_chunk::<2>().map(|id| u16::from_be_bytes(*id));
    let probe = channel.probe.take_if(|probe| Some(probe.id) == id);
    if let Some(probe) = probe {
        let valid = is_valid_relay_response(&probe.query, &answer);
        channel.forget(probe.id, probe.copies - 1);
        if valid {
            channel.last_answer = Instant::now();
            return true;
        }
        return channel.stray(None);
    }
    let Some((id, question)) = id.and_then(|id| questions.remove(&id).map(|held| (id, held)))
    else {
        return channel.stray(id);
    };
    channel.forget(id, question.copies().saturating_sub(1));
    if !is_valid_relay_response(&question.query, &answer) {
        let _ = question.answer.send(Err(denied()));
        return channel.stray(None);
    }
    channel.last_answer = Instant::now();
    if let Some(learner) = channel.guard.udp_learner() {
        learner.observed_response();
    }
    answer[..2].copy_from_slice(&question.id);
    let _ = question.answer.send(Ok(answer));
    true
}

#[cfg(test)]
#[path = "held_relay_dns_tests.rs"]
mod tests;
