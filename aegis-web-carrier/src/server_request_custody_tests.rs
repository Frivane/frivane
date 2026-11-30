//! Request-task custody at owner return, over the actual TLS/h2 path.
//!
//! A connection task owns the request tasks it spawned. When the owner loop
//! stops, each of them must be gone before `serve_with_accept` returns: a
//! request task that is merely aborted still holds its request permit until
//! the runtime reaps it.
use super::*;

/// One admitted POST whose body stays open. Dropping it resets the stream.
struct OpenUpload {
    _response: h2::client::ResponseFuture,
    _body: h2::SendStream<Bytes>,
}

impl Raw {
    /// Send only the request head. The server's request task then waits for
    /// the body and keeps its request permit until the stream or task ends.
    async fn open_upload(&mut self, server: &Server) -> io::Result<OpenUpload> {
        let descriptor = server.descriptor()?;
        let request = Request::builder()
            .method("POST")
            .uri(format!("https://site.test{}", descriptor.path))
            .header("content-type", "application/octet-stream")
            .header(KEY_HEADER, server.credential.header_value())
            .body(())
            .map_err(convert)?;
        self.send = self.send.clone().ready().await.map_err(convert)?;
        let (response, body) = self.send.send_request(request, false).map_err(convert)?;
        Ok(OpenUpload {
            _response: response,
            _body: body,
        })
    }
}

/// Observable event, not a delay: the server has admitted `expected` requests.
async fn until_active_requests(fixture: &Fixture, expected: usize) {
    timeout(TEST_BOUND, async {
        while fixture.server.stats().active_requests != expected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the server never admitted the open uploads");
}

/// Two connections, each with one request task in flight when the owner is
/// cancelled. Whichever connection task ends second has its request task
/// aborted after the owner was already woken, so an owner that joins only
/// connection tasks returns while that request task is still alive.
#[tokio::test]
async fn cancellation_joins_the_request_tasks_of_every_connection() {
    timeout(TEST_BOUND, async {
        let mut fixture = Fixture::new().await;
        let mut first = fixture.connect().await.unwrap();
        let mut second = fixture.connect().await.unwrap();
        let uploads = [
            first.open_upload(&fixture.server).await.unwrap(),
            second.open_upload(&fixture.server).await.unwrap(),
        ];
        until_active_requests(&fixture, 2).await;
        let before = fixture.server.stats();
        let still_serving = !fixture.owner.as_ref().unwrap().is_finished();
        let (result, returned) = fixture.finish().await;
        first.finish().await;
        second.finish().await;
        drop(uploads);
        // Assertions happen AFTER bounded owned cleanup, even on genuine RED.
        assert_eq!(before.active_connections, 2);
        assert_eq!(before.active_requests, 2);
        assert!(still_serving, "the owner ended before cancellation");
        result.unwrap();
        assert_eq!(returned.active_connections, 0);
        assert_eq!(returned.active_sessions, 0);
        assert_eq!(
            returned.active_requests, 0,
            "owner returned while a request task of a stopped connection was alive"
        );
    })
    .await
    .unwrap();
}
