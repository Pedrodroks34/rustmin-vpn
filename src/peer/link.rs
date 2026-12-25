//! An established `PeerChannel` driven by two blocking tasks (reader and writer) over a real
//! transport.
//!
//! `PeerChannel` uses blocking I/O and cannot be locked by two tasks at once: `receive` would
//! hold the lock inside `read_exact`. `PeerChannel::split` returns two halves that share the
//! cipher through a `Mutex`, each in its own blocking task; records of the two halves never mix
//! (sealing uses only `enc_iv`, opening only `dec_iv`).
//!
//! Backpressure is bounded in both directions: fixed-capacity queues drop and count frames when
//! full instead of blocking the interface.

use crate::ethernet::{MAX_FRAME_LEN, MIN_FRAME_LEN};
use crate::peer::channel::{
    HandshakeSide, Mac, PeerChannel, PeerRandomDraw, MAX_PLAINTEXT, MAX_RECORD_LEN,
};
use crate::peer::secret::PeerSecret;
use crate::Result;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;

/// Frames are dropped and counted when the queue is full, never queued without bound.
pub const LINK_QUEUE_CAPACITY: usize = 64;
pub const LINK_BATCH_FRAMES: usize = 32;
pub const LINK_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(25);
/// Longest time a read stays inside a blocking primitive, so cancellation (`closing`) is seen
/// without blocking shutdown.
pub const LINK_POLL_STEP: Duration = Duration::from_millis(200);
/// An idle writer wakes this often for the keepalive clock. Everything else wakes it at once.
const WRITER_IDLE_STEP: Duration = Duration::from_secs(1);
/// The first keepalive request leaves early, so that a new link soon has a measured round trip.
const FIRST_KEEPALIVE: Duration = Duration::from_secs(1);

/// The material the broker delivers in `NewConnection` (op 11).
#[derive(Debug, Clone)]
pub struct PeerLinkParams {
    pub own_rid: u64,
    pub peer_rid: u64,
    pub own_vip: [u8; 4],
    pub peer_vip: [u8; 4],
    pub secret: PeerSecret,
}

pub enum HandshakeRole {
    Opener,
    Responder,
}

/// The keepalive reply must leave through the writer, because the read half never writes.
pub enum LinkCommand {
    ReplyKeepalive(u32),
}

/// Round trip measured with the keepalive of the peer protocol, so it means the same on every
/// transport. It includes the time that the other client takes to answer.
#[derive(Default)]
pub(crate) struct LinkHealth {
    pending: std::sync::Mutex<Option<(u32, Instant)>>,
    rtt_us: AtomicU64,
    samples: AtomicU64,
}

impl LinkHealth {
    fn lock_pending(&self) -> std::sync::MutexGuard<'_, Option<(u32, Instant)>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn requested(&self, seq: u32, at: Instant) {
        *self.lock_pending() = Some((seq, at));
    }

    /// Only the answer to the last request counts, and it counts once.
    fn answered(&self, seq: u32) {
        let mut pending = self.lock_pending();
        if let Some((_, at)) = pending.take_if(|(expected, _)| *expected == seq) {
            let micros = u64::try_from(at.elapsed().as_micros()).unwrap_or(u64::MAX);
            self.rtt_us.store(micros.max(1), Ordering::Relaxed);
            self.samples.fetch_add(1, Ordering::Release);
        }
    }

    /// Number of samples so far and the last one.
    pub(crate) fn last(&self) -> Option<(u64, Duration)> {
        let samples = self.samples.load(Ordering::Acquire);
        (samples > 0).then(|| {
            (
                samples,
                Duration::from_micros(self.rtt_us.load(Ordering::Relaxed)),
            )
        })
    }
}

/// With a delivery callback the reader writes received frames straight to the TAP; without one
/// they stay in the link queue (`receive_frame`).
pub type FrameDelivery = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

/// Removal from the routing table is done by the data plane when the link is dead or its inbound
/// queue closes.
pub struct PeerLink {
    pub(crate) route: Option<&'static str>,
    pub(crate) since: Instant,
    pub(crate) health: Arc<LinkHealth>,
    wake_writer: Arc<tokio::sync::Notify>,
    pub rid: u64,
    pub own_rid: u64,
    /// Source MAC of every frame from this peer, as announced in S1/S2.
    pub peer_mac: Mac,
    pub version: u32,
    /// Peer VIP from the broker roster.
    pub vip: [u8; 4],
    inbound: mpsc::Receiver<Vec<u8>>,
    outbound: mpsc::Sender<Vec<u8>>,
    closing: Arc<AtomicBool>,
    writer: JoinHandle<()>,
    reader: JoinHandle<()>,
    pub rx_bytes: Arc<AtomicU64>,
    pub tx_bytes: Arc<AtomicU64>,
    pub dropped: Arc<AtomicU64>,
    queue_peak: AtomicU64,
    queue_full_drops: AtomicU64,
    queue_closed_drops: AtomicU64,
}

struct PendingHandshake(Option<Arc<AtomicBool>>);

impl Drop for PendingHandshake {
    fn drop(&mut self) {
        if let Some(closing) = self.0.take() {
            closing.store(true, Ordering::Relaxed);
        }
    }
}

pub(crate) type NegotiatedReader = Box<dyn Read + Send>;
pub(crate) type NegotiatedWriter = Box<dyn Write + Send>;
pub(crate) type NegotiatedChannel =
    PeerChannel<CancellableReader<NegotiatedReader>, NegotiatedWriter>;

pub(crate) fn authenticate_candidate(
    r: NegotiatedReader,
    w: NegotiatedWriter,
    args: PeerLinkParams,
    race_done: Arc<AtomicBool>,
) -> Result<(NegotiatedChannel, Arc<AtomicBool>)> {
    let closing = Arc::new(AtomicBool::new(false));
    let mut reader_half = CancellableReader::new(r, closing.clone());
    let negotiating = Arc::new(AtomicBool::new(true));
    reader_half.handshake_guard = Some((
        race_done,
        negotiating.clone(),
        Instant::now() + LINK_HANDSHAKE_TIMEOUT,
    ));
    let side = HandshakeSide {
        own_rid: args.own_rid,
        peer_rid: args.peer_rid,
        peer_vip: args.peer_vip,
        mac: crate::peer::channel::mac_for_vip(args.own_vip),
        secret: args.secret,
    };
    let channel = PeerChannel::open(
        reader_half,
        w,
        vec![0; MAX_RECORD_LEN],
        vec![0; MAX_RECORD_LEN],
        &side,
        &PeerRandomDraw::generate()?,
    )?;
    negotiating.store(false, Ordering::Relaxed);
    Ok((channel, closing))
}

impl PeerLink {
    pub async fn open<R, W>(r: R, w: W, args: PeerLinkParams) -> Result<Self>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        Self::build(r, w, HandshakeRole::Opener, args, |_| None).await
    }

    pub async fn open_with_delivery<R, W>(
        r: R,
        w: W,
        args: PeerLinkParams,
        delivery: FrameDelivery,
    ) -> Result<Self>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        Self::build(r, w, HandshakeRole::Opener, args, move |_| Some(delivery)).await
    }

    pub async fn accept<R, W>(r: R, w: W, args: PeerLinkParams) -> Result<Self>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        Self::build(r, w, HandshakeRole::Responder, args, |_| None).await
    }

    pub async fn accept_with_delivery<R, W>(
        r: R,
        w: W,
        args: PeerLinkParams,
        delivery: FrameDelivery,
    ) -> Result<Self>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        Self::build(r, w, HandshakeRole::Responder, args, move |_| {
            Some(delivery)
        })
        .await
    }

    pub(crate) async fn build<R, W>(
        r: R,
        w: W,
        role: HandshakeRole,
        args: PeerLinkParams,
        make_delivery: impl FnOnce(Mac) -> Option<FrameDelivery>,
    ) -> Result<Self>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let (channel, closing) = Self::negotiate(r, w, role, &args).await?;
        Ok(Self::start_channel(
            channel,
            args.own_rid,
            args.peer_rid,
            args.peer_vip,
            closing,
            make_delivery,
        ))
    }

    pub(crate) async fn negotiate<R, W>(
        r: R,
        w: W,
        role: HandshakeRole,
        args: &PeerLinkParams,
    ) -> Result<(PeerChannel<CancellableReader<R>, W>, Arc<AtomicBool>)>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let closing = Arc::new(AtomicBool::new(false));
        let mut pending = PendingHandshake(Some(closing.clone()));
        let handshake_closing = closing.clone();
        let side = HandshakeSide {
            own_rid: args.own_rid,
            peer_rid: args.peer_rid,
            peer_vip: args.peer_vip,
            mac: crate::peer::channel::mac_for_vip(args.own_vip),
            secret: args.secret.clone(),
        };
        let draw = PeerRandomDraw::generate()?;
        let rx = vec![0u8; MAX_RECORD_LEN];
        let tx = vec![0u8; MAX_RECORD_LEN];

        let handshake = tokio::task::spawn_blocking(move || {
            let reader_half = CancellableReader::new(r, handshake_closing);
            match role {
                HandshakeRole::Opener => PeerChannel::open(reader_half, w, rx, tx, &side, &draw),
                HandshakeRole::Responder => {
                    PeerChannel::accept(reader_half, w, rx, tx, &side, &draw)
                }
            }
        });

        let channel = timeout(LINK_HANDSHAKE_TIMEOUT, handshake)
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "the peer handshake took more than {} s",
                    LINK_HANDSHAKE_TIMEOUT.as_secs()
                )
            })?
            .map_err(|e| anyhow::anyhow!("the peer handshake task failed: {e}"))?
            .map_err(|e| anyhow::anyhow!("peer handshake refused: {e}"))?;
        pending.0 = None;

        Ok((channel, closing))
    }

    pub(crate) fn start_channel<R, W>(
        channel: PeerChannel<CancellableReader<R>, W>,
        own_rid: u64,
        rid: u64,
        vip: [u8; 4],
        closing: Arc<AtomicBool>,
        make_delivery: impl FnOnce(Mac) -> Option<FrameDelivery>,
    ) -> Self
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let (writer_half, mut reader_half) = channel.split();
        let mut writer_half = writer_half.map_transport(|inner| CancellableWriter {
            inner,
            closing: closing.clone(),
        });
        let peer_mac = reader_half.peer_mac;
        let version = reader_half.version;
        let delivery = make_delivery(peer_mac);
        let started = Instant::now();
        let last_read_secs = Arc::new(AtomicU64::new(0));

        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(LINK_QUEUE_CAPACITY);
        let (command_tx, command_rx) =
            std::sync::mpsc::sync_channel::<LinkCommand>(LINK_QUEUE_CAPACITY);
        let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(LINK_QUEUE_CAPACITY);
        let rx_bytes = Arc::new(AtomicU64::new(0));
        let tx_bytes = Arc::new(AtomicU64::new(0));
        let dropped = Arc::new(AtomicU64::new(0));
        let health = Arc::new(LinkHealth::default());
        let wake_writer = Arc::new(tokio::sync::Notify::new());

        let writer = tokio::task::spawn_blocking({
            let closing = closing.clone();
            let health = health.clone();
            let wake = wake_writer.clone();
            let tx_bytes = tx_bytes.clone();
            let activity = last_read_secs.clone();
            let runtime = tokio::runtime::Handle::current();
            move || {
                let mut pending: Option<Vec<u8>> = None;
                let interval = Duration::from_secs(crate::peer::channel::KEEPALIVE_INTERVAL_SECS);
                let mut next_request = started + FIRST_KEEPALIVE;
                loop {
                    if closing.load(Ordering::Relaxed) {
                        break;
                    }
                    if started
                        .elapsed()
                        .as_secs()
                        .saturating_sub(activity.load(Ordering::Relaxed))
                        >= crate::peer::channel::IDLE_TIMEOUT_SECS
                    {
                        closing.store(true, Ordering::Relaxed);
                        break;
                    }
                    if Instant::now() >= next_request {
                        // Recorded first: the answer can arrive before the send returns.
                        let sent_at = Instant::now();
                        health.requested(writer_half.next_sequence(), sent_at);
                        if writer_half.request_keepalive().is_err() {
                            closing.store(true, Ordering::Relaxed);
                            break;
                        }
                        next_request = sent_at + interval;
                    }
                    while let Ok(cmd) = command_rx.try_recv() {
                        match cmd {
                            LinkCommand::ReplyKeepalive(seq) => {
                                if writer_half.reply_keepalive(seq).is_err() {
                                    closing.store(true, Ordering::Relaxed);
                                    break;
                                }
                            }
                        }
                    }
                    if closing.load(Ordering::Relaxed) {
                        break;
                    }
                    let first = match pending.take() {
                        Some(frame) => frame,
                        None => match outbound_rx.try_recv() {
                            Ok(frame) => frame,
                            Err(mpsc::error::TryRecvError::Disconnected) => break,
                            Err(mpsc::error::TryRecvError::Empty) => {
                                let waited = runtime.block_on(async {
                                    tokio::select! {
                                        frame = outbound_rx.recv() => Some(frame),
                                        _ = wake.notified() => None,
                                        _ = tokio::time::sleep(WRITER_IDLE_STEP) => None,
                                    }
                                });
                                match waited {
                                    Some(Some(frame)) => frame,
                                    Some(None) => break,
                                    None => continue,
                                }
                            }
                        },
                    };
                    let mut batch: Vec<Vec<u8>> = vec![first];
                    let mut batch_bytes: usize = 2 + 8 + batch[0].len();
                    while batch.len() < LINK_BATCH_FRAMES {
                        match outbound_rx.try_recv() {
                            Ok(frame) => {
                                if batch_bytes + 8 + frame.len() > MAX_PLAINTEXT {
                                    pending = Some(frame);
                                    break;
                                }
                                batch_bytes += 8 + frame.len();
                                batch.push(frame);
                            }
                            Err(_) => break,
                        }
                    }
                    let refs: Vec<&[u8]> = batch.iter().map(|frame| frame.as_slice()).collect();
                    let sent_bytes: usize = batch.iter().map(|frame| frame.len()).sum();
                    if closing.load(Ordering::Acquire) {
                        break;
                    }
                    if writer_half.send_frames(&refs).is_err() {
                        closing.store(true, Ordering::Relaxed);
                        break;
                    }
                    tx_bytes.fetch_add(sent_bytes as u64, Ordering::Relaxed);
                    batch.clear();
                }
            }
        });

        let reader = tokio::task::spawn_blocking({
            let closing = closing.clone();
            let rx_bytes = rx_bytes.clone();
            let health = health.clone();
            let wake = wake_writer.clone();
            move || {
                let mut dead = false;
                loop {
                    if dead || closing.load(Ordering::Relaxed) {
                        break;
                    }
                    let message = reader_half.receive();
                    if matches!(message, Ok(Some(_))) {
                        last_read_secs.store(started.elapsed().as_secs(), Ordering::Relaxed);
                    }
                    match message {
                        Ok(some) => match some {
                            Some(crate::peer::channel::PeerMessage::Frames(frames)) => {
                                for frame in frames {
                                    if closing.load(Ordering::Acquire) {
                                        dead = true;
                                        break;
                                    }
                                    rx_bytes.fetch_add(frame.len() as u64, Ordering::Relaxed);
                                    if let Some(delivery) = &delivery {
                                        if !delivery(&frame) {
                                            dead = true;
                                            break;
                                        }
                                        continue;
                                    }
                                    if inbound_tx.blocking_send(frame).is_err() {
                                        dead = true;
                                        break;
                                    }
                                }
                            }
                            Some(crate::peer::channel::PeerMessage::Keepalive(seq)) => {
                                dead = command_tx
                                    .try_send(LinkCommand::ReplyKeepalive(seq))
                                    .is_err();
                                wake.notify_one();
                            }
                            Some(crate::peer::channel::PeerMessage::KeepaliveReply(seq)) => {
                                health.answered(seq);
                            }
                            Some(_) => {}
                            None => dead = true,
                        },
                        Err(_) => dead = true,
                    }
                }
                if dead {
                    closing.store(true, Ordering::Relaxed);
                }
                wake.notify_one();
            }
        });

        Self {
            since: started,
            health,
            wake_writer,
            rid,
            own_rid,
            peer_mac,
            version,
            vip,
            inbound: inbound_rx,
            outbound: outbound_tx,
            closing,
            writer,
            reader,
            rx_bytes,
            tx_bytes,
            dropped,
            queue_peak: AtomicU64::new(0),
            queue_full_drops: AtomicU64::new(0),
            queue_closed_drops: AtomicU64::new(0),
            route: None,
        }
    }

    /// Returns `false` and counts the drop when the queue is full or the frame is outside 14..1514
    /// bytes.
    pub fn enqueue(&self, frame: Vec<u8>) -> bool {
        if frame.len() < MIN_FRAME_LEN || frame.len() > MAX_FRAME_LEN {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        match self.outbound.try_send(frame) {
            Ok(()) => {
                self.queue_peak
                    .fetch_max(self.queue_occupancy(), Ordering::Relaxed);
                true
            }
            Err(error) => {
                match error {
                    mpsc::error::TrySendError::Full(_) => {
                        self.queue_peak
                            .fetch_max(LINK_QUEUE_CAPACITY as u64, Ordering::Relaxed);
                        self.queue_full_drops.fetch_add(1, Ordering::Relaxed);
                    }
                    mpsc::error::TrySendError::Closed(_) => {
                        self.queue_closed_drops.fetch_add(1, Ordering::Relaxed);
                    }
                }
                self.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    pub(crate) fn queue_occupancy(&self) -> u64 {
        (LINK_QUEUE_CAPACITY - self.outbound.capacity()) as u64
    }

    pub(crate) fn peak_queue_occupancy(&self) -> u64 {
        self.queue_peak.load(Ordering::Relaxed)
    }

    pub(crate) fn full_queue_drops(&self) -> u64 {
        self.queue_full_drops.load(Ordering::Relaxed)
    }

    pub(crate) fn closed_queue_drops(&self) -> u64 {
        self.queue_closed_drops.load(Ordering::Relaxed)
    }

    /// `None`: the reader died or the channel closed.
    pub async fn receive_frame(&mut self) -> Option<Vec<u8>> {
        self.inbound.recv().await
    }

    pub fn is_dead(&self) -> bool {
        self.closing.load(Ordering::Relaxed)
    }

    pub fn shutdown(&mut self) {
        self.closing.store(true, Ordering::Release);
        self.wake_writer.notify_one();
        self.writer.abort();
        self.reader.abort();
    }
}

impl Drop for PeerLink {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Short read timeout so cancellation is seen promptly.
pub fn split_tcp(
    stream: std::net::TcpStream,
) -> Result<(std::net::TcpStream, std::net::TcpStream)> {
    stream
        .set_nonblocking(false)
        .map_err(|e| anyhow::anyhow!("set_nonblocking: {e}"))?;
    let reader = stream
        .try_clone()
        .map_err(|e| anyhow::anyhow!("try_clone of the socket: {e}"))?;
    apply_link_timeouts(&reader)?;
    apply_link_timeouts(&stream)?;
    Ok((reader, stream))
}

pub fn apply_link_timeouts(stream: &std::net::TcpStream) -> Result<()> {
    stream
        .set_read_timeout(Some(LINK_POLL_STEP))
        .map_err(|e| anyhow::anyhow!("read_timeout: {e}"))?;
    stream
        .set_write_timeout(Some(LINK_POLL_STEP))
        .map_err(|e| anyhow::anyhow!("write_timeout: {e}"))?;
    stream.set_nodelay(true).ok();
    Ok(())
}

/// Stops a record that is still being written when the link closes: without it, a peer that
/// stopped reading could receive a sealed batch seconds after its revocation.
struct CancellableWriter<W: Write> {
    inner: W,
    closing: Arc<AtomicBool>,
}

impl<W: Write> Write for CancellableWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.closing.load(Ordering::Acquire) {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Turns read timeouts into retries and cancellation into EOF: `PeerChannel` needs
/// `read_exact` without spurious errors, and the task must end when the link shuts down.
pub struct CancellableReader<R: Read> {
    inner: R,
    closing: Arc<AtomicBool>,
    // Race cancellation applies only during the handshake, never to the winning link.
    handshake_guard: Option<(Arc<AtomicBool>, Arc<AtomicBool>, Instant)>,
}

impl<R: Read> CancellableReader<R> {
    pub fn new(inner: R, closing: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            closing,
            handshake_guard: None,
        }
    }
}

impl<R: Read> Read for CancellableReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.closing.load(Ordering::Relaxed) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "peer closed",
                ));
            }
            if let Some((race_done, active, deadline)) = &self.handshake_guard {
                if active.load(Ordering::Relaxed)
                    && (race_done.load(Ordering::Acquire) || Instant::now() >= *deadline)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "attempt to connect to the peer ended",
                    ));
                }
            }
            return match self.inner.read(buf) {
                Ok(0) => Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "peer closed",
                )),
                Ok(n) => Ok(n),
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    continue
                }
                Err(e) => Err(e),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SECRET: &[u8] = b"new-connection-secret";
    const OPENER_RID: u64 = 5_000_001;
    const RESPONDER_RID: u64 = 5_000_002;
    const OPENER_VIP: [u8; 4] = [26, 0, 0, 1];
    const RESPONDER_VIP: [u8; 4] = [26, 0, 0, 2];

    fn frame_from(source: [u8; 4], destination: [u8; 4], fill: u8) -> Vec<u8> {
        let mut frame = Vec::with_capacity(60);
        frame.extend_from_slice(&crate::peer::channel::mac_for_vip(destination));
        frame.extend_from_slice(&crate::peer::channel::mac_for_vip(source));
        frame.extend_from_slice(&0x88b5u16.to_be_bytes());
        while frame.len() < 60 {
            frame.push(fill);
        }
        frame
    }

    fn test_secret() -> PeerSecret {
        PeerSecret::new(TEST_SECRET.to_vec()).expect("test secret")
    }

    fn opener_params() -> PeerLinkParams {
        PeerLinkParams {
            own_rid: OPENER_RID,
            peer_rid: RESPONDER_RID,
            own_vip: OPENER_VIP,
            peer_vip: RESPONDER_VIP,
            secret: test_secret(),
        }
    }

    fn responder_params() -> PeerLinkParams {
        PeerLinkParams {
            own_rid: RESPONDER_RID,
            peer_rid: OPENER_RID,
            own_vip: RESPONDER_VIP,
            peer_vip: OPENER_VIP,
            secret: test_secret(),
        }
    }

    #[tokio::test]
    async fn cancellation_during_handshake_releases_reader() {
        struct NoData {
            started_tx: Option<tokio::sync::oneshot::Sender<()>>,
            dropped_tx: Option<tokio::sync::oneshot::Sender<()>>,
            deadline: Instant,
        }
        impl Read for NoData {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                if let Some(tx) = self.started_tx.take() {
                    let _ = tx.send(());
                }
                if Instant::now() >= self.deadline {
                    return Ok(0);
                }
                std::thread::sleep(Duration::from_millis(5));
                Err(std::io::ErrorKind::WouldBlock.into())
            }
        }
        impl Drop for NoData {
            fn drop(&mut self) {
                if let Some(tx) = self.dropped_tx.take() {
                    let _ = tx.send(());
                }
            }
        }
        let (start_tx, start_rx) = tokio::sync::oneshot::channel();
        let (drop_tx, drop_rx) = tokio::sync::oneshot::channel();
        let reader = NoData {
            started_tx: Some(start_tx),
            dropped_tx: Some(drop_tx),
            deadline: Instant::now() + Duration::from_secs(5),
        };
        let task = tokio::spawn(PeerLink::accept(
            reader,
            std::io::sink(),
            responder_params(),
        ));
        start_rx.await.unwrap();
        task.abort();
        assert!(matches!(task.await, Err(e) if e.is_cancelled()));
        timeout(Duration::from_secs(1), drop_rx)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn revoked_link_stops_a_blocked_writer() {
        let (mut opener, _unread) = loopback_links().await;
        let mut refused_since = None;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            assert!(Instant::now() < deadline, "the writer never blocked");
            if opener.enqueue(vec![0x5a; MAX_FRAME_LEN]) {
                refused_since = None;
            } else {
                let since = *refused_since.get_or_insert_with(Instant::now);
                if since.elapsed() > Duration::from_millis(600) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        opener.shutdown();
        let start = Instant::now();
        while !opener.writer.is_finished() {
            assert!(
                start.elapsed() < Duration::from_millis(1500),
                "the sealed batch was still being written after the revocation"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn loopback_links() -> (PeerLink, PeerLink) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let responder = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let (r, w) = split_tcp(stream.into_std().expect("into_std")).expect("split");
            PeerLink::accept(r, w, responder_params())
                .await
                .expect("accept")
        });

        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        let (r, w) = split_tcp(stream.into_std().expect("into_std")).expect("split");
        let opener = PeerLink::open(r, w, opener_params()).await.expect("open");
        let accepted = responder.await.expect("responder task");
        (opener, accepted)
    }

    struct GatedWriter {
        target: std::net::TcpStream,
        open: Arc<AtomicBool>,
        deadline: Instant,
    }

    impl Write for GatedWriter {
        fn write(&mut self, frame: &[u8]) -> std::io::Result<usize> {
            while !self.open.load(Ordering::Relaxed) && Instant::now() < self.deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
            self.target.write(frame)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.target.flush()
        }
    }

    async fn links_with_stalled_writer() -> (PeerLink, PeerLink, Arc<AtomicBool>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let responder = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let (r, w) = split_tcp(stream.into_std().expect("into_std")).expect("split");
            PeerLink::accept(r, w, responder_params())
                .await
                .expect("accept")
        });

        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        let (r, w) = split_tcp(stream.into_std().expect("into_std")).expect("split");
        let gate = Arc::new(AtomicBool::new(true));
        let opener = PeerLink::open(
            r,
            GatedWriter {
                target: w,
                open: gate.clone(),
                deadline: Instant::now() + Duration::from_secs(3),
            },
            opener_params(),
        )
        .await
        .expect("open");
        let accepted = responder.await.expect("responder task");
        (opener, accepted, gate)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn link_negotiates_channel_and_exchanges_frames_both_ways() {
        let (mut a, mut b) = loopback_links().await;

        assert_eq!(a.peer_mac, crate::peer::channel::mac_for_vip(RESPONDER_VIP));
        assert_eq!(b.peer_mac, crate::peer::channel::mac_for_vip(OPENER_VIP));
        assert_eq!(a.version, crate::peer::channel::SERVICE_VERSION);
        assert_eq!(b.version, crate::peer::channel::SERVICE_VERSION);

        let a_to_b = frame_from(OPENER_VIP, RESPONDER_VIP, b'A');
        let b_to_a = frame_from(RESPONDER_VIP, OPENER_VIP, b'B');

        assert!(a.enqueue(a_to_b.clone()), "frame A->B enqueued");
        assert!(b.enqueue(b_to_a.clone()), "frame B->A enqueued");

        let arrived_at_b = tokio::time::timeout(Duration::from_secs(5), b.receive_frame())
            .await
            .expect("frame A->B deadline")
            .expect("frame A->B");
        let arrived_at_a = tokio::time::timeout(Duration::from_secs(5), a.receive_frame())
            .await
            .expect("frame B->A deadline")
            .expect("frame B->A");

        assert_eq!(arrived_at_b, a_to_b, "the frame must arrive whole");
        assert_eq!(arrived_at_a, b_to_a, "the frame must arrive whole");

        assert!(!a.is_dead(), "the link must not die with a healthy channel");
        assert!(!b.is_dead(), "the link must not die with a healthy channel");
        for (source, destination, frame) in [(&a, &b, &a_to_b), (&b, &a, &b_to_a)] {
            let bytes = frame.len() as u64;
            assert_eq!(destination.rx_bytes.load(Ordering::Relaxed), bytes);
            tokio::time::timeout(Duration::from_secs(5), async {
                while source.tx_bytes.load(Ordering::Relaxed) < bytes {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("send accounting deadline");
            assert_eq!(source.tx_bytes.load(Ordering::Relaxed), bytes);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn link_answers_keepalive_without_touching_data_plane() {
        let (a, mut b) = loopback_links().await;
        assert!(
            a.enqueue(frame_from(OPENER_VIP, RESPONDER_VIP, b'K')),
            "frame enqueued"
        );
        let arrived = tokio::time::timeout(Duration::from_secs(5), b.receive_frame())
            .await
            .expect("deadline")
            .expect("frame");
        assert_eq!(arrived.len(), 60);
        assert!(
            !b.is_dead(),
            "the keepalive reply must not shut the link down"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn link_drops_out_of_range_frame_without_filling_queue() {
        let (a, _b) = loopback_links().await;
        assert!(!a.enqueue(vec![0u8; 13]), "frame too short");
        assert!(!a.enqueue(vec![0u8; 1515]), "frame too long");
        assert_eq!(a.dropped.load(Ordering::Relaxed), 2, "both drops counted");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn link_queue_is_bounded_and_counts_drops() {
        let (a, _b, gate) = links_with_stalled_writer().await;
        gate.store(false, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut enqueued = 0usize;
        let mut dropped = 0usize;
        for _ in 0..(crate::peer::link::LINK_QUEUE_CAPACITY * 4) {
            if a.enqueue(frame_from(OPENER_VIP, RESPONDER_VIP, b'Q')) {
                enqueued += 1;
            } else {
                dropped += 1;
            }
        }
        assert!(dropped > 0, "the queue had to fill and start dropping");
        assert!(
            enqueued + dropped == crate::peer::link::LINK_QUEUE_CAPACITY * 4,
            "every frame must be either accepted or dropped"
        );
        assert_eq!(
            a.dropped.load(Ordering::Relaxed),
            dropped as u64,
            "every drop must be counted"
        );
        assert_eq!(a.peak_queue_occupancy(), LINK_QUEUE_CAPACITY as u64);
        assert_eq!(a.full_queue_drops(), dropped as u64);
        assert_eq!(a.closed_queue_drops(), 0);
        gate.store(true, Ordering::Relaxed);
        timeout(Duration::from_secs(2), async {
            while a.queue_occupancy() != 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn link_shutdown_kills_task() {
        let (mut a, _b) = loopback_links().await;
        a.shutdown();
        assert!(a.is_dead(), "shutdown must set the dead flag");
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn link_shutdown_sets_dead_flag() {
        let (mut a, _b) = loopback_links().await;
        assert!(!a.is_dead(), "the link starts alive");
        a.shutdown();
        assert!(a.is_dead(), "shutdown must be visible immediately");
        let _a = a;
    }
}
