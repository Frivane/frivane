//! Ранний старт шлюза OpenWrt: procd запускает клиент в S19, до netifd (S20), и у lo ещё нет
//! 127.0.0.1. Рабочий UDP захвата привязывается к 127.0.0.1 и без адреса падал до готовности
//! (r8z-eb1: client_failed, error_kind other). Клиент ждёт адрес, а не завершается: запрет держит
//! шлюз, готовность (ready.json) появляется только после привязки всех слушателей.
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

const FIRST: Duration = Duration::from_millis(100);
const LONGEST: Duration = Duration::from_secs(30);

/// Ждёт, пока 127.0.0.1 можно привязать. Возвращает число пауз. Иные ошибки — настоящий отказ.
pub(crate) async fn wait() -> io::Result<u32> {
    wait_with(probe, tokio::time::sleep).await
}

fn probe() -> io::Result<()> {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map(drop)
}

pub(crate) async fn wait_with<P, S, F>(mut probe: P, mut sleep: S) -> io::Result<u32>
where
    P: FnMut() -> io::Result<()>,
    S: FnMut(Duration) -> F,
    F: Future<Output = ()>,
{
    let mut pause = FIRST;
    let mut waits = 0;
    loop {
        match probe() {
            Ok(()) => {
                if waits > 0 {
                    tracing::info!(waits, "loopback address ready; starting local ingress");
                }
                return Ok(waits);
            }
            Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable => {
                if waits == 0 {
                    tracing::warn!("loopback address not ready yet; waiting instead of exiting");
                }
                sleep(pause).await;
                waits += 1;
                pause = (pause * 2).min(LONGEST);
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn missing() -> io::Error {
        io::Error::from(io::ErrorKind::AddrNotAvailable)
    }

    #[tokio::test]
    async fn start_without_loopback_waits_instead_of_exiting() {
        // Адреса нет 12 проверок подряд (дольше 2 мин паузами), затем netifd поднимает lo.
        let left = RefCell::new(12);
        let pauses = RefCell::new(Vec::new());
        let result = wait_with(
            || {
                let mut left = left.borrow_mut();
                if *left == 0 {
                    return Ok(());
                }
                *left -= 1;
                Err(missing())
            },
            |pause| {
                pauses.borrow_mut().push(pause);
                async {}
            },
        )
        .await;
        assert_eq!(result.unwrap(), 12);
        let pauses = pauses.into_inner();
        assert_eq!(pauses[0], FIRST);
        assert!(pauses.windows(2).all(|w| w[1] >= w[0]), "{pauses:?}");
        assert!(pauses.iter().all(|p| *p <= LONGEST), "{pauses:?}");
        assert_eq!(*pauses.last().unwrap(), LONGEST);
        assert!(pauses.iter().sum::<Duration>() > Duration::from_secs(90));
    }

    #[tokio::test]
    async fn other_bind_errors_still_fail() {
        let result = wait_with(
            || Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            |_| async {},
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn present_loopback_starts_at_once() {
        assert_eq!(wait().await.unwrap(), 0);
    }
}
