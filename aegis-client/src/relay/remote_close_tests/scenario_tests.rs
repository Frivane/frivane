//! The closes themselves, each over one freshly opened session.

use super::CLOSE_LIMIT;
use aegis_core::RelaySettings;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

/// Both cross the HTTP/2 stream window (128 KiB) and the queues on the way.
const LARGE: usize = 1024 * 1024;
const UPLOAD: usize = 256 * 1024;
/// Shared-token carriers pace their writes, so a transfer may take seconds.
const TRANSFER_LIMIT: Duration = Duration::from_secs(30);
const OPEN_LIMIT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug)]
pub(super) enum Scenario {
    TargetCloses,
    LargeResponseThenClose,
    ProgramCloses,
    ProgramHalfCloses,
    TargetHalfCloses,
    UploadEndsAfterTheTarget,
    ProgramResets,
    TargetResets,
    TargetResetsThenProgramSends,
}

type Outcome = Result<(), String>;

struct Session {
    program: TcpStream,
    target: TcpStream,
    tunnel: Tunnel,
}

struct Tunnel(tokio::task::JoinHandle<anyhow::Result<()>>);

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Tunnel {
    /// The client must not keep a session both peers have left.
    async fn ended(&mut self) -> Result<anyhow::Result<()>, String> {
        timeout(CLOSE_LIMIT, &mut self.0)
            .await
            .map_err(|_| "client keeps the finished session".to_owned())?
            .map_err(|error| format!("client task: {error}"))
    }

    async fn ended_cleanly(&mut self) -> Outcome {
        self.ended()
            .await?
            .map_err(|error| format!("client reports a failed session: {error:#}"))
    }
}

impl Session {
    /// Opens a session and exchanges one message each way over it.
    async fn open(relay: &RelaySettings) -> Result<Self, String> {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = target.local_addr().unwrap().port();
        let programs = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut program = TcpStream::connect(programs.local_addr().unwrap())
            .await
            .unwrap();
        let (local, _) = programs.accept().await.unwrap();
        let relay = relay.clone();
        let mut tunnel = Tunnel(tokio::spawn(async move {
            let host = "127.0.0.1".to_owned();
            super::super::run_relay_tunnel(local, &relay, host, port, None, None, None).await
        }));
        let mut target = tokio::select! {
            accepted = target.accept() => accepted.unwrap().0,
            ended = &mut tunnel.0 => return Err(format!("no session: {ended:?}")),
            _ = tokio::time::sleep(OPEN_LIMIT) => return Err("no session in time".into()),
        };
        program.write_all(b"ping").await.unwrap();
        let mut message = [0; 4];
        timeout(OPEN_LIMIT, target.read_exact(&mut message))
            .await
            .map_err(|_| "request did not arrive")?
            .map_err(|error| format!("request: {error}"))?;
        target.write_all(b"pong").await.unwrap();
        timeout(OPEN_LIMIT, program.read_exact(&mut message))
            .await
            .map_err(|_| "response did not arrive")?
            .map_err(|error| format!("response: {error}"))?;
        assert_eq!(&message, b"pong");
        Ok(Self {
            program,
            target,
            tunnel,
        })
    }
}

impl Scenario {
    pub(super) async fn run(self, relay: &RelaySettings) -> Outcome {
        let session = Session::open(relay).await?;
        match self {
            Self::TargetCloses => target_closes(session).await,
            Self::LargeResponseThenClose => large_response(session).await,
            Self::ProgramCloses => program_closes(session).await,
            Self::ProgramHalfCloses => program_half_closes(session).await,
            Self::TargetHalfCloses => target_half_closes(session).await,
            Self::UploadEndsAfterTheTarget => upload_ends_after_the_target(session).await,
            Self::ProgramResets => program_resets(session).await,
            Self::TargetResets => target_resets(session).await,
            Self::TargetResetsThenProgramSends => target_resets_then_program_sends(session).await,
        }
    }
}

fn pattern(length: usize) -> Vec<u8> {
    (0..length).map(|n| (n % 251) as u8).collect()
}

/// Everything up to the end of the stream, which must come within `limit`.
async fn read_whole(
    who: &str,
    stream: &mut TcpStream,
    expected: &[u8],
    limit: Duration,
) -> Outcome {
    let mut received = Vec::new();
    match timeout(limit, stream.read_to_end(&mut received)).await {
        Err(_) => Err(format!(
            "{who} has {} of {} bytes and no close in {limit:?}",
            received.len(),
            expected.len()
        )),
        Ok(Err(error)) => Err(format!("{who} got {} bytes, {error}", received.len())),
        Ok(Ok(_)) if received != expected => Err(format!(
            "{who} got {} bytes instead of {}, or other content",
            received.len(),
            expected.len()
        )),
        Ok(Ok(_)) => Ok(()),
    }
}

/// The session is over for `stream`; a reset is as good as an end here.
async fn sees_an_end(who: &str, stream: &mut TcpStream) -> Outcome {
    let mut rest = Vec::new();
    match timeout(CLOSE_LIMIT, stream.read_to_end(&mut rest)).await {
        Err(_) => Err(format!("{who} has no end in {CLOSE_LIMIT:?}")),
        Ok(ended) => {
            let how = ended.map_or("reset", |_| "end of stream");
            eprintln!("remote-close: {who} sees {how}");
            Ok(())
        }
    }
}

fn reset(stream: TcpStream) {
    stream.set_zero_linger().unwrap();
    drop(stream);
}

/// `Connection: close` without a length: only the close ends the response.
async fn target_closes(mut session: Session) -> Outcome {
    session.target.write_all(b"hello\n").await.unwrap();
    drop(session.target);
    read_whole("program", &mut session.program, b"hello\n", CLOSE_LIMIT).await?;
    drop(session.program);
    session.tunnel.ended_cleanly().await
}

async fn large_response(mut session: Session) -> Outcome {
    let response = pattern(LARGE);
    let sent = response.clone();
    let mut target = session.target;
    let sending = tokio::spawn(async move {
        target.write_all(&sent).await.unwrap();
        // Dropped here: the close follows the last byte at once.
    });
    // Let the queues fill, so the close waits behind unread data.
    tokio::time::sleep(Duration::from_millis(300)).await;
    read_whole("program", &mut session.program, &response, TRANSFER_LIMIT).await?;
    sending.await.unwrap();
    drop(session.program);
    session.tunnel.ended_cleanly().await
}

async fn program_closes(mut session: Session) -> Outcome {
    session.program.write_all(b"bye").await.unwrap();
    drop(session.program);
    read_whole("target", &mut session.target, b"bye", CLOSE_LIMIT).await?;
    drop(session.target);
    session.tunnel.ended_cleanly().await
}

async fn program_half_closes(mut session: Session) -> Outcome {
    let (request, response) = (pattern(UPLOAD), pattern(LARGE));
    let (expected, reply) = (request.clone(), response.clone());
    let mut target = session.target;
    let answering = tokio::spawn(async move {
        read_whole("target", &mut target, &expected, TRANSFER_LIMIT).await?;
        tokio::time::sleep(Duration::from_millis(700)).await;
        target.write_all(&reply).await.unwrap();
        Outcome::Ok(())
    });
    session.program.write_all(&request).await.unwrap();
    session.program.shutdown().await.unwrap();
    let received = read_whole("program", &mut session.program, &response, TRANSFER_LIMIT).await;
    answering.await.unwrap()?;
    received?;
    session.tunnel.ended_cleanly().await
}

/// The target is done sending; the program reads that end and goes on.
async fn after_an_early_answer(session: &mut Session) -> Outcome {
    session.target.write_all(b"early answer").await.unwrap();
    session.target.shutdown().await.unwrap();
    let program = &mut session.program;
    read_whole("program", program, b"early answer", CLOSE_LIMIT).await
}

async fn target_half_closes(mut session: Session) -> Outcome {
    after_an_early_answer(&mut session).await?;
    let upload = pattern(UPLOAD);
    let mut received = vec![0; UPLOAD];
    let (sent, arrived) = tokio::join!(
        session.program.write_all(&upload),
        timeout(TRANSFER_LIMIT, session.target.read_exact(&mut received)),
    );
    sent.map_err(|error| format!("upload after the early answer: {error}"))?;
    arrived
        .map_err(|_| "upload after the early answer did not arrive")?
        .map_err(|error| format!("upload after the early answer: {error}"))?;
    if received != upload {
        return Err("upload after the early answer has other content".into());
    }
    session.program.shutdown().await.unwrap();
    read_whole("target", &mut session.target, b"", CLOSE_LIMIT).await?;
    session.tunnel.ended_cleanly().await
}

/// As above, but the program closes right behind its last byte.
async fn upload_ends_after_the_target(mut session: Session) -> Outcome {
    after_an_early_answer(&mut session).await?;
    let upload = pattern(UPLOAD);
    let program = &mut session.program;
    let sending = async {
        program.write_all(&upload).await?;
        program.shutdown().await
    };
    let receiving = read_whole("target", &mut session.target, &upload, TRANSFER_LIMIT);
    let (sent, received) = tokio::join!(sending, receiving);
    sent.map_err(|error| format!("upload after the early answer: {error}"))?;
    received?;
    session.tunnel.ended_cleanly().await
}

async fn program_resets(mut session: Session) -> Outcome {
    reset(session.program);
    sees_an_end("target", &mut session.target).await?;
    drop(session.target);
    session.tunnel.ended().await.map(|_| ())
}

async fn target_resets(mut session: Session) -> Outcome {
    reset(session.target);
    sees_an_end("program", &mut session.program).await?;
    drop(session.program);
    session.tunnel.ended().await.map(|_| ())
}

/// The relay learns about the reset from its own failed write at the latest.
async fn target_resets_then_program_sends(mut session: Session) -> Outcome {
    reset(session.target);
    // Two writes apart: the first may still reach the target's closed port.
    for _ in 0..2 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if session.program.write_all(b"more").await.is_err() {
            break;
        }
    }
    sees_an_end("program", &mut session.program).await?;
    drop(session.program);
    session.tunnel.ended().await.map(|_| ())
}
