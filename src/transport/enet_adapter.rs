//! Adapts the ENET message channel to the byte stream the peer protocol (SH) expects.
//!
//! - A single-threaded runtime on a dedicated thread owns the channel; callers see
//!   `io::Read`/`io::Write`.
//! - Both queues are bounded (`QUEUE_CAPACITY`). A full write queue yields `WouldBlock`; a full
//!   outbound queue makes ENET hold the message instead of queueing without bound.
//! - Ordering is preserved.
//! - One ENET message is one record (spec 04 §7.2), without the 4-byte prefix: reads turn each
//!   message into `u32be(len) ‖ message`, writes split the `u32be(len) ‖ record` stream back
//!   into one ENET message per record.
//!
//! ENET establishes a channel, not an identity: the peer handshake running on top proves the
//! identity.

use crate::transport::PeerTransport;
use std::io::{self, Read, Write};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

use crate::transport::enet_channel::EnetChannel;

/// Bounded on purpose: a peer that does not consume cannot queue unlimited frames.
pub const QUEUE_CAPACITY: usize = 64;

const POLL: Duration = Duration::from_millis(1);

const READ_STEP: Duration = Duration::from_millis(2);

pub type EnetRuntimeGuard = Arc<tokio::runtime::Runtime>;

pub struct EnetAdapter {
    to_enet: SyncSender<Vec<u8>>,
    from_enet: Receiver<Vec<u8>>,
    closed: Arc<AtomicBool>,
}

impl EnetAdapter {
    /// For when the caller's runtime outlives the channel: the ENET pump was spawned on it.
    pub fn new(channel: EnetChannel) -> Self {
        Self::with_runtime(channel, None)
    }

    pub fn with_runtime(channel: EnetChannel, runtime_guard: Option<EnetRuntimeGuard>) -> Self {
        let (to_enet_tx, to_enet_rx) = mpsc::sync_channel::<Vec<u8>>(QUEUE_CAPACITY);
        let (from_enet_tx, from_enet_rx) = mpsc::sync_channel::<Vec<u8>>(QUEUE_CAPACITY);
        let closed = Arc::new(AtomicBool::new(false));
        let pump_closed = Arc::clone(&closed);
        let spawned = std::thread::Builder::new()
            .name("enet-adapter".to_string())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                match runtime {
                    Ok(rt) => {
                        rt.block_on(pump(channel, to_enet_rx, from_enet_tx, pump_closed));
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "ENET adapter runtime unavailable");
                        pump_closed.store(true, Ordering::Relaxed);
                    }
                }
                drop(runtime_guard);
            });
        // Without its thread the adapter is a closed channel: the peer handshake fails.
        if let Err(e) = spawned {
            tracing::warn!(error = %e, "ENET adapter thread unavailable");
            closed.store(true, Ordering::Relaxed);
        }
        Self {
            to_enet: to_enet_tx,
            from_enet: from_enet_rx,
            closed,
        }
    }

    pub fn reader(&mut self) -> EnetReader {
        EnetReader {
            buf: Vec::new(),
            pos: 0,
            end: 0,
            rx: std::mem::replace(&mut self.from_enet, mpsc::sync_channel(1).1),
        }
    }

    pub fn writer(&self) -> EnetWriter {
        EnetWriter {
            tx: self.to_enet.clone(),
            closed: Arc::clone(&self.closed),
            pending: Vec::new(),
        }
    }

    /// The ENET pump lives as long as the writer.
    pub fn split(mut self) -> (EnetReader, EnetWriter) {
        let e = self.writer();
        let l = self.reader();
        (l, e)
    }
}

/// Never blocks: `try_recv`/`try_send` in a short loop, pausing 1 ms when ENET has nothing ready.
async fn pump(
    mut channel: EnetChannel,
    to_enet_rx: Receiver<Vec<u8>>,
    from_enet_tx: SyncSender<Vec<u8>>,
    closed: Arc<AtomicBool>,
) {
    let mut received_pending: Option<Vec<u8>> = None;
    let mut send_pending: Option<Vec<u8>> = None;
    while !closed.load(Ordering::Relaxed) {
        for _ in 0..QUEUE_CAPACITY {
            if closed.load(Ordering::Relaxed) {
                return;
            }
            let msg = match send_pending.take() {
                Some(msg) => msg,
                None => match to_enet_rx.try_recv() {
                    Ok(msg) => msg,
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        closed.store(true, Ordering::Relaxed);
                        return;
                    }
                },
            };
            match channel.try_send(&msg).await {
                Ok(true) => {}
                Ok(false) => {
                    send_pending = Some(msg);
                    break;
                }
                Err(_) => {
                    closed.store(true, Ordering::Relaxed);
                    return;
                }
            }
        }
        // A frame already acknowledged by ENET waits for queue room instead of being dropped.
        match received_pending {
            Some(frame) => match from_enet_tx.try_send(frame) {
                Ok(()) => received_pending = None,
                Err(mpsc::TrySendError::Full(f)) => {
                    received_pending = Some(f);
                    tokio::time::sleep(POLL).await;
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    closed.store(true, Ordering::Relaxed);
                    break;
                }
            },
            None => match tokio::time::timeout(POLL, channel.receive()).await {
                Ok(Ok(packet)) => match from_enet_tx.try_send(packet.payload) {
                    Ok(()) => {}
                    Err(mpsc::TrySendError::Full(f)) => received_pending = Some(f),
                    Err(mpsc::TrySendError::Disconnected(_)) => {
                        closed.store(true, Ordering::Relaxed);
                        break;
                    }
                },
                Ok(Err(_)) => {
                    closed.store(true, Ordering::Relaxed);
                    break;
                }
                Err(_) => {}
            },
        }
    }
}

/// Blocks for `READ_STEP` and returns `WouldBlock` when empty, like the direct TCP socket.
pub struct EnetReader {
    buf: Vec<u8>,
    pos: usize,
    end: usize,
    rx: Receiver<Vec<u8>>,
}

impl Read for EnetReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.pos >= self.end {
            match self.rx.recv_timeout(READ_STEP) {
                Ok(bytes) => {
                    self.buf.clear();
                    self.buf
                        .extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                    self.buf.extend_from_slice(&bytes);
                    self.pos = 0;
                    self.end = self.buf.len();
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    return Err(io::Error::new(io::ErrorKind::WouldBlock, "no data in ENET"))
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Ok(0);
                }
            }
        }
        let n = (self.end - self.pos).min(buf.len());
        buf[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

pub struct EnetWriter {
    tx: SyncSender<Vec<u8>>,
    closed: Arc<AtomicBool>,
    pending: Vec<u8>,
}

/// A link that was closed, for example by a revocation, sends nothing that was still queued.
impl Drop for EnetWriter {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Relaxed);
    }
}

impl Write for EnetWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "ENET channel closed",
            ));
        }
        let mark = self.pending.len();
        let header_bytes = 4usize.saturating_sub(mark).min(buf.len());
        self.pending.extend_from_slice(&buf[..header_bytes]);
        if self.pending.len() < 4 {
            return Ok(header_bytes);
        }
        let size = u32::from_be_bytes([
            self.pending[0],
            self.pending[1],
            self.pending[2],
            self.pending[3],
        ]) as usize;
        if !(1..=crate::peer::channel::MAX_RECORD_LEN).contains(&size) {
            self.closed.store(true, Ordering::Relaxed);
            self.pending.clear();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid record size",
            ));
        }
        let n = (4 + size - mark).min(buf.len());
        self.pending.extend_from_slice(&buf[header_bytes..n]);
        if self.pending.len() < 4 + size {
            return Ok(n);
        }
        match self.tx.try_send(self.pending[4..].to_vec()) {
            Ok(()) => {
                self.pending.clear();
                Ok(n)
            }
            Err(e) => {
                self.pending.truncate(mark);
                Err(match e {
                    TrySendError::Full(_) => {
                        io::Error::new(io::ErrorKind::WouldBlock, "the ENET queue is full")
                    }
                    TrySendError::Disconnected(_) => {
                        io::Error::new(io::ErrorKind::BrokenPipe, "ENET channel closed")
                    }
                })
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "ENET channel closed",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::sync_channel;

    fn test_writer(capacity: usize) -> (EnetWriter, Receiver<Vec<u8>>) {
        let (tx, rx) = sync_channel::<Vec<u8>>(capacity);
        let closed = Arc::new(AtomicBool::new(false));
        (
            EnetWriter {
                tx,
                closed,
                pending: Vec::new(),
            },
            rx,
        )
    }

    fn test_reader(messages: Vec<Vec<u8>>) -> EnetReader {
        let (tx, rx) = sync_channel::<Vec<u8>>(messages.len().max(1));
        for m in messages {
            tx.send(m).expect("test message");
        }
        drop(tx);
        EnetReader {
            buf: Vec::new(),
            pos: 0,
            end: 0,
            rx,
        }
    }

    fn record(body: &[u8]) -> Vec<u8> {
        let mut v = (body.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn test_writer_one_message_per_record() {
        let (mut w, rx) = test_writer(4);
        let body = [7u8; 40];
        w.write_all(&record(&body)).expect("whole record");
        assert_eq!(rx.try_recv().unwrap(), body.to_vec());
        assert!(rx.try_recv().is_err(), "no message left over");
    }

    #[test]
    fn test_writer_accepts_record_in_pieces() {
        let (mut w, rx) = test_writer(4);
        let body = [3u8; 100];
        let stream = record(&body);
        for piece in stream.chunks(7) {
            w.write_all(piece).expect("piece");
        }
        assert_eq!(rx.try_recv().unwrap(), body.to_vec());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn test_writer_several_records_in_one_write() {
        let (mut w, rx) = test_writer(8);
        let mut stream = record(&[1u8; 10]);
        stream.extend_from_slice(&record(&[2u8; 20]));
        stream.extend_from_slice(&record(&[3u8; 5]));
        w.write_all(&stream).expect("stream");
        assert_eq!(rx.try_recv().unwrap(), vec![1u8; 10]);
        assert_eq!(rx.try_recv().unwrap(), vec![2u8; 20]);
        assert_eq!(rx.try_recv().unwrap(), vec![3u8; 5]);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn test_writer_full_queue_retry_does_not_duplicate() {
        let (mut w, rx) = test_writer(1);
        let a = record(&[9u8; 30]);
        let b = record(&[4u8; 30]);
        w.write_all(&a).expect("first record");
        assert_eq!(
            w.write(&b).expect_err("queue full").kind(),
            io::ErrorKind::WouldBlock
        );
        let first = rx.recv().expect("the first record comes out intact");
        assert_eq!(first, vec![9u8; 30]);
        w.write_all(&b).expect("retry of the second record");
        assert_eq!(rx.recv().expect("second record"), vec![4u8; 30]);
        assert!(rx.try_recv().is_err(), "nothing duplicated");
    }

    #[test]
    fn partial_write_of_several_records() {
        let a = record(&[7; 8]);
        let b = record(&[8; 12]);
        let stream = [a.clone(), b.clone()].concat();
        for start in 0..a.len() {
            let (mut w, rx) = test_writer(1);
            w.write_all(&a[..start]).unwrap();
            let n = w.write(&stream[start..]).unwrap();
            assert_eq!(n, a.len() - start);
            let rest = &stream[start + n..];
            assert_eq!(w.write(rest).unwrap_err().kind(), io::ErrorKind::WouldBlock);
            assert_eq!(rx.try_recv().unwrap(), a[4..]);
            w.write_all(rest).unwrap();
            assert_eq!(rx.try_recv().unwrap(), b[4..]);
            assert!(rx.try_recv().is_err());
        }
    }

    #[test]
    fn full_queue_preserves_header_and_partial_body() {
        let b = record(&[3; 9]);
        for start in 1..b.len() {
            let (mut w, rx) = test_writer(1);
            w.write_all(&record(&[1])).unwrap();
            w.write_all(&b[..start]).unwrap();
            let rest = &b[start..];
            assert_eq!(w.write(rest).unwrap_err().kind(), io::ErrorKind::WouldBlock);
            assert_eq!(rx.try_recv().unwrap(), [1]);
            w.write_all(rest).unwrap();
            assert_eq!(rx.try_recv().unwrap(), b[4..]);
            assert!(rx.try_recv().is_err());
        }
    }

    #[test]
    fn oversized_length_does_not_accumulate_data() {
        let (mut w, rx) = test_writer(1);
        assert_eq!(
            w.write(&u32::MAX.to_be_bytes()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            w.write(&record(&[1])).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn concurrent_writers_preserve_records_and_per_producer_order() {
        let (mut a, rx) = test_writer(1);
        let mut b = EnetWriter {
            tx: a.tx.clone(),
            closed: Arc::clone(&a.closed),
            pending: Vec::new(),
        };
        std::thread::scope(|scope| {
            for (id, w) in [(0, &mut a), (1, &mut b)] {
                scope.spawn(move || {
                    let stream: Vec<u8> = (0..64).flat_map(|i| record(&[id, i])).collect();
                    let mut rest = stream.as_slice();
                    let deadline = std::time::Instant::now() + Duration::from_secs(5);
                    while !rest.is_empty() {
                        assert!(std::time::Instant::now() < deadline);
                        match w.write(rest) {
                            Ok(0) => panic!("write made no progress"),
                            Ok(n) => rest = &rest[n..],
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                std::thread::yield_now()
                            }
                            Err(e) => panic!("{e}"),
                        }
                    }
                });
            }
            let mut next_index = [0; 2];
            for _ in 0..128 {
                let msg = rx.recv_timeout(Duration::from_secs(5)).unwrap();
                let id = msg[0] as usize;
                assert_eq!(msg, [msg[0], next_index[id]]);
                next_index[id] += 1;
            }
            assert_eq!(next_index, [64, 64]);
        });
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn test_writer_rejects_empty_record() {
        let (mut w, _rx) = test_writer(2);
        let err = w.write_all(&[0, 0, 0, 0]).expect_err("zero length");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn test_reader_one_message_becomes_one_record() {
        let mut l = test_reader(vec![vec![5u8; 12]]);
        let mut stream = Vec::new();
        let mut buf = [0u8; 3];
        loop {
            match l.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => stream.extend_from_slice(&buf[..n]),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => panic!("{e}"),
            }
        }
        assert_eq!(stream, record(&[5u8; 12]));
    }

    #[test]
    fn test_reader_preserves_message_order() {
        let mut l = test_reader(vec![vec![1u8; 4], vec![2u8; 6], vec![3u8; 2]]);
        let mut stream = Vec::new();
        let mut buf = [0u8; 5];
        loop {
            match l.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => stream.extend_from_slice(&buf[..n]),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => panic!("{e}"),
            }
        }
        let mut expected = record(&[1u8; 4]);
        expected.extend_from_slice(&record(&[2u8; 6]));
        expected.extend_from_slice(&record(&[3u8; 2]));
        assert_eq!(stream, expected);
    }

    #[test]
    fn test_exact_read_spans_the_message() {
        let mut l = test_reader(vec![vec![8u8; 20]]);
        let mut body = [0u8; 20];
        let mut header_bytes = [0u8; 4];
        l.read_exact(&mut header_bytes).expect("header");
        l.read_exact(&mut body).expect("body");
        assert_eq!(header_bytes, (20u32).to_be_bytes());
        assert_eq!(body, [8u8; 20]);
    }

    #[test]
    fn test_writer_and_reader_round_trip() {
        let (mut w, rx) = test_writer(4);
        let body: Vec<u8> = (0..64u8).collect();
        w.write_all(&record(&body)).expect("write");
        let message = rx.try_recv().unwrap();
        let mut l = test_reader(vec![message]);
        let mut received = [0u8; 4 + 64];
        let mut read_count = 0;
        while read_count < received.len() {
            match l.read(&mut received[read_count..]) {
                Ok(0) => break,
                Ok(n) => read_count += n,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => panic!("{e}"),
            }
        }
        assert_eq!(&received[..4], &(64u32).to_be_bytes());
        assert_eq!(&received[4..], &body[..]);
    }
}
