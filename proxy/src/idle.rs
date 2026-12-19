//! mitmproxy's `tcp_timeout` (600 s, [`IDLE_TIMEOUT`]) for intercepted traffic, as the
//! passthrough splice already has it:
//! - a client connection with no byte in either direction for that long is closed
//!   ([`Watched`] records activity, [`until_idle`] ends the connection's task);
//! - on h2, one silent stream must not hold up the rest, so each exchange is bounded the
//!   same way: the wait for the upstream's response head ends after that long without a
//!   request-body frame either ([`Watch`] on the request body feeds the same [`Activity`]),
//!   and a response body that sends no frame for that long ends in an error.
//!
//! mitmproxy has no separate response-header timeout: its only bound is this idle one, on
//! each connection. These per-exchange bounds use the same rule, so a request that is
//! answered slowly but within it is never cut.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

pub use crate::passthrough::IDLE_TIMEOUT;

/// When something last happened.
#[derive(Debug)]
pub(crate) struct Activity(Mutex<Instant>, AtomicBool);

impl Activity {
    pub(crate) fn new() -> Activity {
        Activity(Mutex::new(Instant::now()), AtomicBool::new(false))
    }

    /// Whether a write has gone out on the connection (the TLS handshake's first flight).
    pub(crate) fn wrote(&self) -> bool {
        self.1.load(Ordering::SeqCst)
    }

    pub(crate) fn touch(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    pub(crate) fn last(&self) -> Instant {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Runs `fut` until it ends, or until `activity` has been still for `idle` (None).
pub(crate) async fn until_idle<F: Future>(
    fut: F,
    activity: &Activity,
    idle: Duration,
) -> Option<F::Output> {
    tokio::pin!(fut);
    loop {
        let deadline = activity.last() + idle;
        tokio::select! {
            out = &mut fut => return Some(out),
            _ = tokio::time::sleep_until(deadline) => {
                if activity.last() + idle <= Instant::now() {
                    return None;
                }
            }
        }
    }
}

/// A connection that records in `activity` every read or write that moves bytes.
pub(crate) struct Watched<C> {
    inner: C,
    activity: Arc<Activity>,
}

impl<C> Watched<C> {
    pub(crate) fn new(inner: C, activity: Arc<Activity>) -> Watched<C> {
        Watched { inner, activity }
    }
}

impl<C: AsyncRead + Unpin> AsyncRead for Watched<C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.activity.touch();
        }
        poll
    }
}

impl<C: AsyncWrite + Unpin> AsyncWrite for Watched<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        if matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
            this.activity.1.store(true, Ordering::SeqCst);
            this.activity.touch();
        }
        poll
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
            this.activity.1.store(true, Ordering::SeqCst);
            this.activity.touch();
        }
        poll
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A body that records each frame in `activity` and, with a limit, fails once it has sent
/// no frame for that long.
pub(crate) struct Watch<B> {
    inner: B,
    activity: Arc<Activity>,
    limit: Option<(Duration, Pin<Box<Sleep>>)>,
}

impl<B> Watch<B> {
    /// Records frames only (a request body: the response-head wait watches it).
    pub(crate) fn recording(inner: B, activity: Arc<Activity>) -> Watch<B> {
        Watch {
            inner,
            activity,
            limit: None,
        }
    }

    /// Records frames, and fails after `idle` without one (a response body).
    pub(crate) fn bounded(inner: B, activity: Arc<Activity>, idle: Duration) -> Watch<B> {
        let sleep = Box::pin(tokio::time::sleep(idle));
        Watch {
            inner,
            activity,
            limit: Some((idle, sleep)),
        }
    }
}

impl<B> hyper::body::Body for Watch<B>
where
    B: hyper::body::Body + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = B::Data;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<B::Data>, BoxError>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(frame) => {
                this.activity.touch();
                if let Some((idle, sleep)) = &mut this.limit {
                    sleep.as_mut().reset(Instant::now() + *idle);
                }
                Poll::Ready(frame.map(|f| f.map_err(Into::into)))
            }
            Poll::Pending => {
                if let Some((idle, sleep)) = &mut this.limit
                    && sleep.as_mut().poll(cx).is_ready()
                {
                    let why = format!("no data for {} s", idle.as_secs());
                    return Poll::Ready(Some(Err(why.into())));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use hyper::body::{Bytes, Frame};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const IDLE: Duration = IDLE_TIMEOUT;

    #[tokio::test(start_paused = true)]
    async fn a_silent_connection_is_closed_after_600_s() {
        let (client, server) = tokio::io::duplex(64);
        let activity = Arc::new(Activity::new());
        let mut server = Watched::new(server, activity.clone());
        let started = Instant::now();
        // The server waits for a request that never comes.
        let serve = async move {
            let mut buf = [0u8; 8];
            let _ = server.read(&mut buf).await;
        };
        assert!(until_idle(serve, &activity, IDLE).await.is_none());
        assert_eq!(started.elapsed().as_secs(), IDLE.as_secs());
        drop(client);
    }

    #[tokio::test(start_paused = true)]
    async fn traffic_either_way_keeps_a_connection_open() {
        let (mut client, server) = tokio::io::duplex(64);
        let activity = Arc::new(Activity::new());
        let mut server = Watched::new(server, activity.clone());
        // Echoes each byte; ends when the client closes.
        let serve = async move {
            let mut buf = [0u8; 1];
            while let Ok(1) = server.read(&mut buf).await {
                server.write_all(&buf).await.unwrap();
            }
        };
        let talk = async move {
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_secs(500)).await;
                client.write_all(b"x").await.unwrap();
                let mut b = [0u8; 1];
                client.read_exact(&mut b).await.unwrap();
            }
            drop(client);
        };
        let started = Instant::now();
        let (served, ()) = tokio::join!(until_idle(serve, &activity, IDLE), talk);
        assert!(served.is_some(), "closed while in use");
        assert!(started.elapsed() >= Duration::from_secs(2000));
    }

    #[tokio::test(start_paused = true)]
    async fn writes_alone_count_as_activity() {
        let (mut client, server) = tokio::io::duplex(1024);
        let activity = Arc::new(Activity::new());
        let mut server = Watched::new(server, activity.clone());
        // A long response: a chunk every 500 s, nothing from the client.
        let serve = async move {
            for _ in 0..3 {
                tokio::time::sleep(Duration::from_secs(500)).await;
                server.write_all(b"chunk").await.unwrap();
            }
        };
        let read = async move {
            let mut got = vec![0u8; 15];
            client.read_exact(&mut got).await.unwrap();
        };
        let (served, ()) = tokio::join!(until_idle(serve, &activity, IDLE), read);
        assert!(served.is_some());
    }

    /// A body fed by a channel.
    struct Chan(tokio::sync::mpsc::Receiver<Bytes>);

    impl hyper::body::Body for Chan {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            self.get_mut()
                .0
                .poll_recv(cx)
                .map(|b| b.map(|b| Ok(Frame::data(b))))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_response_body_fails_after_600_s() {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let activity = Arc::new(Activity::new());
        let mut body = Watch::bounded(Chan(rx), activity, IDLE);
        let started = Instant::now();
        tx.send(Bytes::from_static(b"a")).await.unwrap();
        assert!(body.frame().await.unwrap().is_ok());
        // Frames 500 s apart keep it going.
        tokio::spawn({
            let tx = tx.clone();
            async move {
                tokio::time::sleep(Duration::from_secs(500)).await;
                tx.send(Bytes::from_static(b"b")).await.unwrap();
            }
        });
        assert!(body.frame().await.unwrap().is_ok());
        assert_eq!(started.elapsed().as_secs(), 500);
        // Then nothing: an error 600 s after the last frame.
        let err = body.frame().await.unwrap().unwrap_err();
        assert!(err.to_string().contains("600"), "{err}");
        assert_eq!(started.elapsed().as_secs(), 1100);
        drop(tx);
    }

    #[tokio::test(start_paused = true)]
    async fn the_response_head_wait_follows_the_request_body() {
        // An upstream that never answers: the wait ends 600 s after the last request-body
        // frame, not 600 s after the request started.
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let activity = Arc::new(Activity::new());
        let mut upload = Watch::recording(Chan(rx), activity.clone());
        tokio::spawn(async move {
            for _ in 0..2 {
                tokio::time::sleep(Duration::from_secs(400)).await;
                tx.send(Bytes::from_static(b"part")).await.unwrap();
            }
        });
        let started = Instant::now();
        let never_answers = async move {
            while let Some(Ok(_)) = upload.frame().await {}
            std::future::pending::<()>().await
        };
        assert!(until_idle(never_answers, &activity, IDLE).await.is_none());
        assert_eq!(started.elapsed().as_secs(), 800 + 600);
    }
}
