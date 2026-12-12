//! The DNS channel against a relay end held by the test, on paused time.
use super::*;
use crate::test_relay::{aaaa_query, dns_answer};
use std::sync::atomic::AtomicUsize;
use tokio::io::DuplexStream;

const BUDGET: Duration = Duration::from_secs(5);

/// `keep` whose opens this test answers: each takes the next relay end, or
/// fails when there is none.
struct Kit {
    lane: Arc<DnsLane>,
    ends: mpsc::UnboundedSender<Channel>,
    opens: Arc<AtomicUsize>,
    limiter: Arc<EstablishLimiter>,
    task: tokio::task::JoinHandle<()>,
}

impl Kit {
    fn new() -> Self {
        let (questions, asked) = mpsc::channel(MAX_OPEN);
        let (ends, mut held) = mpsc::unbounded_channel::<Channel>();
        let opens = Arc::new(AtomicUsize::new(0));
        let counted = opens.clone();
        let task = tokio::spawn(keep(asked, BUDGET, move || {
            counted.fetch_add(1, Ordering::SeqCst);
            let next = held.try_recv();
            async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                next.map_err(|_| io::ErrorKind::ConnectionRefused.into())
            }
        }));
        Self {
            lane: Arc::new(DnsLane {
                target: "9.9.9.9:53".parse().unwrap(),
                budget: BUDGET,
                questions,
            }),
            ends,
            opens,
            limiter: EstablishLimiter::new(Default::default()),
            task,
        }
    }

    /// A relay end the next open gets.
    fn relay(&self) -> DuplexStream {
        let (ours, relay) = tokio::io::duplex(64 * 1024);
        let mut ticket = self.limiter.live_ticket();
        self.ends
            .send(Channel::new(
                Inner::datagrams(Box::new(ours)),
                CarrierGuard::Web(Box::pin(std::future::pending())),
                self.limiter.take_live(&mut ticket).unwrap(),
                Box::new(|| true),
            ))
            .unwrap_or_else(|_| panic!("the keeper ended"));
        relay
    }

    fn ask(&self, query: Vec<u8>) -> tokio::task::JoinHandle<anyhow::Result<Vec<u8>>> {
        let lane = self.lane.clone();
        tokio::spawn(async move { lane.ask(&query).await })
    }
}

async fn question(relay: &mut DuplexStream) -> Vec<u8> {
    let read = secure_channel::datagram::read(relay).await;
    read.unwrap().expect("a question")
}

async fn reply(relay: &mut DuplexStream, answer: &[u8]) {
    secure_channel::datagram::write(relay, answer)
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn equal_ids_travel_apart_and_answers_come_back_in_any_order() {
    let kit = Kit::new();
    let mut relay = kit.relay();
    // Both callers drew the same ID, as two applications may.
    let queries = [aaaa_query(7, "a.test"), aaaa_query(7, "b.test")];
    let first = kit.ask(queries[0].clone());
    let sent = question(&mut relay).await;
    let second = kit.ask(queries[1].clone());
    let other = question(&mut relay).await;
    assert_ne!(sent[..2], other[..2], "one ID for two questions");
    assert_eq!(sent[2..], queries[0][2..]);
    reply(&mut relay, &dns_answer(&other).unwrap()).await;
    reply(&mut relay, &dns_answer(&sent).unwrap()).await;
    assert_eq!(
        second.await.unwrap().unwrap(),
        dns_answer(&queries[1]).unwrap()
    );
    assert_eq!(
        first.await.unwrap().unwrap(),
        dns_answer(&queries[0]).unwrap()
    );
    assert_eq!(kit.opens.load(Ordering::SeqCst), 1);
}

/// A blind forger's answers: IDs nobody asked under. Copies still due of
/// other questions excuse none of them.
#[tokio::test(start_paused = true)]
async fn forged_answers_reach_no_caller_and_end_the_channel() {
    let kit = Kit::new();
    let (mut relay, mut next) = (kit.relay(), kit.relay());
    let mut sent = Vec::new();
    let queries: Vec<_> = (0..40).map(|n| aaaa_query(n, "a.test")).collect();
    let mut asked = Vec::new();
    for query in &queries {
        asked.push(kit.ask(query.clone()));
        sent.push(question(&mut relay).await);
    }
    let used: Vec<_> = sent.iter().map(|query| query[..2].to_vec()).collect();
    let mut forged = sent[0].clone();
    let free = (0..u16::MAX).map(u16::to_be_bytes);
    for id in free
        .filter(|id| !used.contains(&id.to_vec()))
        .take(MAX_STRAYS as usize)
    {
        forged[..2].copy_from_slice(&id);
        reply(&mut relay, &dns_answer(&forged).unwrap()).await;
    }
    for _ in &queries {
        let again = question(&mut next).await;
        reply(&mut next, &dns_answer(&again).unwrap()).await;
    }
    for (asked, query) in asked.into_iter().zip(&queries) {
        assert_eq!(asked.await.unwrap().unwrap(), dns_answer(query).unwrap());
    }
    assert_eq!(kit.opens.load(Ordering::SeqCst), 2);
}

/// The right ID under another question, and an answer that repeats no
/// question: each fails its own question at once and disturbs no other.
#[tokio::test(start_paused = true)]
async fn a_bad_answer_fails_its_own_question_at_once() {
    let kit = Kit::new();
    let mut relay = kit.relay();
    let neighbour = kit.ask(aaaa_query(1, "b.test"));
    let held = question(&mut relay).await;
    let mut other = aaaa_query(0, "evil.test");
    let mut bare = vec![0, 0, 0x81, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    for bad in [&mut other, &mut bare] {
        let began = Instant::now();
        let asked = kit.ask(aaaa_query(7, "a.test"));
        let sent = question(&mut relay).await;
        bad[..2].copy_from_slice(&sent[..2]);
        let bad = dns_answer(bad).unwrap_or(bad.clone());
        reply(&mut relay, &bad).await;
        assert!(asked.await.unwrap().is_err());
        assert!(began.elapsed() < Duration::from_millis(100));
    }
    assert!(!neighbour.is_finished());
    reply(&mut relay, &dns_answer(&held).unwrap()).await;
    neighbour.await.unwrap().unwrap();
    assert_eq!(kit.opens.load(Ordering::SeqCst), 1);
}

/// One name the resolver never answers, alone on the channel: it ends with
/// its own budget, and the channel, whose probe is answered, stays.
#[tokio::test(start_paused = true)]
async fn one_unanswered_question_keeps_the_channel() {
    let kit = Kit::new();
    let mut relay = kit.relay();
    let began = Instant::now();
    let silent = kit.ask(aaaa_query(7, "dead.test"));
    let dead = question(&mut relay).await;
    let (mut probes, mut copies) = (0, 0);
    while !silent.is_finished() {
        let sent = tokio::time::timeout(Duration::from_millis(50), question(&mut relay)).await;
        match sent {
            Ok(sent) if sent == dead => copies += 1,
            Ok(probe) => {
                probes += 1;
                assert_eq!(probe[12..], [0, 0, 2, 0, 1], "not the root");
                reply(&mut relay, &dns_answer(&probe).unwrap_or(answered(probe))).await;
            }
            Err(_) => {}
        }
    }
    assert!(silent.await.unwrap().is_err());
    assert!(began.elapsed() >= BUDGET);
    assert_eq!(copies, RESEND.len());
    assert!((1..=2).contains(&probes), "{probes}");
    // Its answers come late after all: no stray, whatever their number.
    for _ in 0..=copies {
        reply(&mut relay, &dns_answer(&dead).unwrap()).await;
    }
    let query = aaaa_query(8, "b.test");
    let asked = kit.ask(query.clone());
    let sent = question(&mut relay).await;
    reply(&mut relay, &dns_answer(&sent).unwrap()).await;
    assert_eq!(asked.await.unwrap().unwrap(), dns_answer(&query).unwrap());
    assert_eq!(kit.opens.load(Ordering::SeqCst), 1);
}

/// `query` as an answer without records.
fn answered(mut query: Vec<u8>) -> Vec<u8> {
    query[2] |= 0x80;
    query
}

#[tokio::test(start_paused = true)]
async fn a_lost_channel_passes_its_questions_to_the_next() {
    let kit = Kit::new();
    let (mut relay, mut next) = (kit.relay(), kit.relay());
    let query = aaaa_query(7, "a.test");
    let asked = kit.ask(query.clone());
    question(&mut relay).await;
    drop(relay);
    let again = question(&mut next).await;
    reply(&mut next, &dns_answer(&again).unwrap()).await;
    assert_eq!(asked.await.unwrap().unwrap(), dns_answer(&query).unwrap());
}

#[tokio::test(start_paused = true)]
async fn a_silent_channel_is_replaced_after_its_probe() {
    let kit = Kit::new();
    let (mut relay, mut next) = (kit.relay(), kit.relay());
    let query = aaaa_query(7, "a.test");
    let began = Instant::now();
    let asked = kit.ask(query.clone());
    let sent = question(&mut relay).await;
    assert_eq!(question(&mut relay).await, sent, "sent again, the same");
    let probe = question(&mut relay).await;
    assert_ne!(probe[..2], sent[..2]);
    assert_eq!(question(&mut relay).await, probe, "the probe, again");
    let again = question(&mut next).await;
    let gone = RESEND[0] + PROBE_WAIT;
    assert!(began.elapsed() >= gone);
    assert!(began.elapsed() < gone + Duration::from_millis(500));
    reply(&mut next, &dns_answer(&again).unwrap()).await;
    assert_eq!(asked.await.unwrap().unwrap(), dns_answer(&query).unwrap());
}

#[tokio::test(start_paused = true)]
async fn a_refused_open_fails_its_questions_and_the_next_one_opens_again() {
    let kit = Kit::new();
    let refused = kit.ask(aaaa_query(7, "a.test")).await.unwrap();
    assert!(refused.is_err());
    let mut relay = kit.relay();
    let query = aaaa_query(8, "b.test");
    let asked = kit.ask(query.clone());
    let sent = question(&mut relay).await;
    reply(&mut relay, &dns_answer(&sent).unwrap()).await;
    assert_eq!(asked.await.unwrap().unwrap(), dns_answer(&query).unwrap());
}

#[tokio::test(start_paused = true)]
async fn a_worn_channel_is_replaced_without_losing_an_answer() {
    let kit = Kit::new();
    let (mut relay, mut next) = (kit.relay(), kit.relay());
    let query = aaaa_query(7, "a.test");
    for _ in 1..MAX_ASKED {
        let asked = kit.ask(query.clone());
        let sent = question(&mut relay).await;
        reply(&mut relay, &dns_answer(&sent).unwrap()).await;
        asked.await.unwrap().unwrap();
    }
    assert_eq!(kit.opens.load(Ordering::SeqCst), 1);
    // The last one it takes is still open as its replacement comes up.
    let asked = kit.ask(query.clone());
    question(&mut relay).await;
    let again = question(&mut next).await;
    reply(&mut next, &dns_answer(&again).unwrap()).await;
    asked.await.unwrap().unwrap();
    assert_eq!(kit.opens.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn an_old_channel_without_a_replacement_still_serves() {
    let kit = Kit::new();
    let mut relay = kit.relay();
    // Its age is over, and every open after it is refused.
    tokio::time::sleep(MAX_AGE + Duration::from_secs(30)).await;
    let opens = kit.opens.load(Ordering::SeqCst);
    assert!(
        (2..=7).contains(&opens),
        "{opens} opens, each after a pause"
    );
    let query = aaaa_query(7, "a.test");
    let asked = kit.ask(query.clone());
    let sent = question(&mut relay).await;
    reply(&mut relay, &dns_answer(&sent).unwrap()).await;
    assert_eq!(asked.await.unwrap().unwrap(), dns_answer(&query).unwrap());
}

#[tokio::test(start_paused = true)]
async fn the_keeper_ends_with_its_session_and_takes_only_its_own_questions() {
    let kit = Kit::new();
    let target = |host: &str, port| ConnectTarget {
        host: host.into(),
        port,
    };
    let query = aaaa_query(7, "a.test");
    assert!(kit.lane.serves(&target("9.9.9.9", 53), &query));
    assert!(!kit.lane.serves(&target("9.9.9.10", 53), &query));
    assert!(!kit.lane.serves(&target("9.9.9.9", 54), &query));
    assert!(!kit.lane.serves(&target("9.9.9.9", 53), b"not DNS"));
    let Kit { lane, task, .. } = kit;
    drop(lane);
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("outlived its session")
        .unwrap();
}
