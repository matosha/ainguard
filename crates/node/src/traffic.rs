//! Process-lifetime traffic on the node's listeners and OpenAI-compatible API.
//! Keep counts, never request contents. One sampler serves every console tab.
use axum::serve::Listener;
use serde::Serialize;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

pub struct Counter {
    incoming: AtomicU64,
    outgoing: AtomicU64,
}

impl Counter {
    const fn new() -> Self {
        Self {
            incoming: AtomicU64::new(0),
            outgoing: AtomicU64::new(0),
        }
    }

    pub fn received(&self, n: usize) {
        self.incoming.fetch_add(n as u64, Relaxed);
    }
    pub fn sent(&self, n: usize) {
        self.outgoing.fetch_add(n as u64, Relaxed);
    }
    fn totals(&self) -> [u64; 2] {
        [self.incoming.load(Relaxed), self.outgoing.load(Relaxed)]
    }
}

pub static FLEET: Counter = Counter::new();
static CONSOLE: Counter = Counter::new();
pub static AI: Counter = Counter::new();

#[derive(Clone, Copy, Default, Serialize)]
pub struct Reading {
    pub received_bytes: u64,
    pub sent_bytes: u64,
    received_per_second: f64,
    sent_per_second: f64,
}

impl Reading {
    fn update(&mut self, [rx, tx]: [u64; 2], elapsed: f64) {
        self.received_per_second = rx.saturating_sub(self.received_bytes) as f64 / elapsed;
        self.sent_per_second = tx.saturating_sub(self.sent_bytes) as f64 / elapsed;
        self.received_bytes = rx;
        self.sent_bytes = tx;
    }
}

#[derive(Clone, Copy, Default, Serialize)]
pub struct Traffic {
    pub total: Reading,
    fleet: Reading,
    console: Reading,
    ai: Reading,
    uptime_secs: u64,
}

impl Traffic {
    fn update(&mut self, fleet: [u64; 2], console: [u64; 2], ai: [u64; 2], elapsed: f64) {
        self.fleet.update(fleet, elapsed);
        self.console.update(console, elapsed);
        self.ai.update(ai, elapsed);
        self.total.update(
            std::array::from_fn(|i| fleet[i] + console[i] + ai[i]),
            elapsed,
        );
    }
}

pub static SAMPLE: LazyLock<tokio::sync::watch::Sender<Option<Traffic>>> =
    LazyLock::new(|| tokio::sync::watch::channel(None).0);

pub fn snapshot() -> Option<Traffic> {
    *SAMPLE.borrow()
}

struct AgentMeter {
    counter: Arc<Counter>,
    reading: Reading,
}

static AGENTS: LazyLock<Mutex<HashMap<Uuid, AgentMeter>>> = LazyLock::new(Default::default);

pub fn agent(id: Uuid) -> Option<Reading> {
    AGENTS.lock().unwrap().get(&id).map(|m| m.reading)
}

#[cfg(test)]
pub fn agents() -> HashMap<Uuid, Reading> {
    AGENTS
        .lock()
        .unwrap()
        .iter()
        .map(|(id, m)| (*id, m.reading))
        .collect()
}

#[derive(Default)]
struct Connection {
    assigned: Option<Arc<Counter>>,
    received: usize,
    sent: usize,
}

/// Accumulate the handshake locally until a certificate has been authenticated.
/// A keep-alive connection is credited exactly once, never by client-supplied ID.
#[derive(Clone, Default)]
pub struct Attribution(Arc<Mutex<Connection>>);

impl Attribution {
    pub fn bind(&self, id: Uuid) {
        let mut conn = self.0.lock().unwrap();
        if conn.assigned.is_some() {
            return;
        }
        let counter = AGENTS
            .lock()
            .unwrap()
            .entry(id)
            .or_insert_with(|| AgentMeter {
                counter: Arc::new(Counter::new()),
                reading: Reading::default(),
            })
            .counter
            .clone();
        counter.received(conn.received);
        counter.sent(conn.sent);
        conn.assigned = Some(counter);
    }

    fn count(&self, rx: usize, tx: usize) {
        let mut conn = self.0.lock().unwrap();
        if let Some(counter) = &conn.assigned {
            counter.received(rx);
            counter.sent(tx);
        } else {
            conn.received += rx;
            conn.sent += tx;
        }
    }
}

pub async fn sample() {
    let started = Instant::now();
    let mut previous = started;
    let mut traffic = Traffic::default();
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let now = Instant::now();
        traffic.update(
            FLEET.totals(),
            CONSOLE.totals(),
            AI.totals(),
            (now - previous).as_secs_f64(),
        );
        traffic.uptime_secs = (now - started).as_secs();
        for meter in AGENTS.lock().unwrap().values_mut() {
            meter
                .reading
                .update(meter.counter.totals(), (now - previous).as_secs_f64());
        }
        SAMPLE.send_replace(Some(traffic));
        previous = now;
    }
}

/// Count successful socket transfers below TLS (including handshakes).
pub struct Metered<T>(pub T, pub &'static Counter, pub Option<Attribution>);

impl<T: AsyncRead + Unpin> AsyncRead for Metered<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.0).poll_read(cx, buf))?;
        let n = buf.filled().len() - before;
        self.1.received(n);
        if let Some(meter) = &self.2 {
            meter.count(n, 0);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Metered<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.0).poll_write(cx, buf))?;
        self.1.sent(n);
        if let Some(meter) = &self.2 {
            meter.count(0, n);
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

pub struct Console(pub TcpListener);
impl Listener for Console {
    type Io = Metered<TcpStream>;
    type Addr = SocketAddr;
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (stream, peer) = Listener::accept(&mut self.0).await;
        (Metered(stream, &CONSOLE, None), peer)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn rates_use_deltas_and_actual_elapsed_time() {
        let mut t = Traffic::default();
        t.update([100, 0], [50, 20], [0, 30], 5.0);
        assert_eq!(t.total.received_bytes, 150);
        assert_eq!(t.total.sent_per_second, 10.0);
        t.update([100, 0], [50, 20], [25, 30], 6.25);
        assert_eq!(t.total.received_per_second, 4.0);
        assert_eq!(t.total.sent_per_second, 0.0);
        assert_eq!(t.total.sent_bytes, 50);
    }

    #[test]
    fn only_authenticated_connections_are_attributed_once() {
        let meter = Attribution::default();
        let id = Uuid::new_v4();
        meter.count(234, 567);
        assert!(!agents().contains_key(&id));
        meter.bind(id);
        meter.count(10, 20);
        meter.bind(id);
        let next = Attribution::default();
        next.bind(id);
        next.count(12, 21);
        assert_eq!(AGENTS.lock().unwrap()[&id].counter.totals(), [256, 608]);
    }

    #[tokio::test]
    async fn partial_writes_and_reads_count_only_transferred_bytes() {
        static TEST: Counter = Counter::new();
        let (a, mut b) = tokio::io::duplex(3);
        let mut socket = Metered(a, &TEST, None);
        assert_eq!(socket.write(b"12345").await.unwrap(), 3);
        b.write_all(b"ab").await.unwrap();
        let mut buf = [0; 16];
        assert_eq!(socket.read(&mut buf).await.unwrap(), 2);
        assert_eq!(TEST.totals(), [2, 3]);
    }
}
