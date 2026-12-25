use crate::client::control_flow::UdpPresence;
use crate::datapath::DataPlane;
use crate::peer::direct_tcp::{accept_optional_preamble, PreambleSeen, PREAMBLE_TIMEOUT};
use crate::peer::direct_udp::{
    is_loopback, random_nonce, Punch, PunchRole, UdpAttempt, INITIAL_INTERVAL_MS, INITIAL_PHASE_MS,
    PUNCH_CHOSEN, PUNCH_PROBE, PUNCH_SIZE, RENDEZVOUS_WINDOW, ROUND_INTERVAL_MS,
};
use crate::protocol::control::{
    build_mapped_announcement, build_udp_announcement, NewConnection, ServerMessage,
};
use crate::transport::{enet_adapter::EnetAdapter, ChannelConfig};
use anyhow::{ensure, Context, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::block_in_place;

pub struct InboundCandidates {
    cid: u64,
    correlation: u64,
    local_candidates: bool,
    mapped: bool,
    sender: mpsc::Sender<Vec<SocketAddr>>,
}

impl InboundCandidates {
    pub fn new(cid: u64) -> (Self, mpsc::Receiver<Vec<SocketAddr>>) {
        static NEXT_CORRELATION: AtomicU64 = AtomicU64::new(1);
        let (sender, receiver) = mpsc::channel(2);
        let correlation = NEXT_CORRELATION.fetch_add(1, Ordering::Relaxed);
        (
            Self {
                cid,
                correlation,
                local_candidates: false,
                mapped: false,
                sender,
            },
            receiver,
        )
    }

    pub fn cid(&self) -> u64 {
        self.cid
    }

    pub fn correlation(&self) -> u64 {
        self.correlation
    }

    pub fn sender_closed(&self) -> bool {
        self.sender.is_closed()
    }

    pub fn forward(&mut self, msg: &ServerMessage) {
        let (cid, op, received, endpoints) = match msg {
            ServerMessage::UdpCandidates(c) => {
                (c.cid, 29, &mut self.local_candidates, c.candidates.clone())
            }
            ServerMessage::MappedEndpoint(e) => (e.cid, 7, &mut self.mapped, vec![e.endpoint]),
            _ => return,
        };
        let correlation = self.correlation;
        let reason = if cid != self.cid {
            "cid_mismatch"
        } else if *received {
            "duplicate"
        } else if endpoints.is_empty() {
            "no_candidates"
        } else if self.sender.try_send(endpoints).is_ok() {
            *received = true;
            "forwarded"
        } else {
            "rendezvous_unavailable"
        };
        tracing::debug!(correlation, op, reason, "candidates received by acceptor");
    }
}

pub struct UdpAnnouncement {
    pub socket: std::net::UdpSocket,
    pub nonce: u16,
    pub local: SocketAddr,
    pub messages: Vec<Vec<u8>>,
}

/// Blocks for the UES discovery, so it must run without the control session.
pub fn prepare_announcement(
    ues_hosts: &[[u8; 4]],
    tcp_local_ip: IpAddr,
    cid: u64,
) -> Result<UdpAnnouncement> {
    let mut candidate = UdpPresence::new(ues_hosts)?;
    let mapped_endpoint = candidate.step();
    let socket = candidate.socket;
    socket.set_read_timeout(None)?;
    socket.set_nonblocking(true)?;
    let local = SocketAddr::new(tcp_local_ip, socket.local_addr()?.port());
    let nonce = random_nonce()?;
    let mut messages = vec![build_udp_announcement(cid, &[local], Some(nonce))?];
    if let Some(SocketAddr::V4(addr)) = mapped_endpoint {
        messages.push(build_mapped_announcement(
            cid,
            *addr.ip(),
            addr.port(),
            Some(nonce),
        )?);
    }
    Ok(UdpAnnouncement {
        socket,
        nonce,
        local,
        messages,
    })
}

pub fn announce_on(
    ues_hosts: &[[u8; 4]],
    tcp_local_ip: IpAddr,
    cid: u64,
    mut send: impl FnMut(&[u8]) -> Result<()>,
) -> Result<(std::net::UdpSocket, u16, SocketAddr)> {
    let announcement = prepare_announcement(ues_hosts, tcp_local_ip, cid)?;
    for message in &announcement.messages {
        send(message)?;
    }
    Ok((announcement.socket, announcement.nonce, announcement.local))
}

/// The address of a member and the admission under which it was read.
pub struct AdmittedPeer {
    pub vip: [u8; 4],
    pub revision: u64,
}

pub async fn accept_inbound(
    plane: Arc<DataPlane>,
    socket: tokio::net::UdpSocket,
    nonce: u16,
    nc: NewConnection,
    peer: AdmittedPeer,
    candidates: (mpsc::Receiver<Vec<SocketAddr>>, SocketAddr, u64),
    offered: Instant,
) -> Result<()> {
    let (candidates, local, correlation) = candidates;
    let AdmittedPeer { vip, revision } = peer;
    let mut attempt = UdpAttempt::new(socket, PunchRole::Acceptor, nonce)?;
    let destination = inbound_rendezvous(&mut attempt, candidates, local, correlation).await?;
    tracing::info!(rid = nc.rid, "the UDP path to the peer is open");
    let channel = attempt
        .connect_enet(destination, ChannelConfig::default())
        .await?;
    let (reader, mut writer) = EnetAdapter::new(channel).split();
    let (reader, preamble_seen) = block_in_place(|| {
        accept_optional_preamble(reader, &mut writer, nc.rid, nc.cid, PREAMBLE_TIMEOUT)
    })?;
    ensure!(
        !matches!(preamble_seen, PreambleSeen::Invalid),
        "invalid preamble"
    );
    let rid = plane
        .accept_link_with_route(
            reader,
            writer,
            nc.rid,
            vip,
            nc.secret,
            revision,
            Some("ENET"),
            Some(offered),
        )
        .await?;
    let p = plane.link(rid).context("no peer after the registration")?;
    tracing::info!(
        rid,
        vip = %Ipv4Addr::from(vip),
        mac = ?p.peer_mac,
        transport = "enet",
        "link connected on the inbound path and registered in the data plane"
    );
    Ok(())
}

pub async fn inbound_rendezvous(
    attempt: &mut UdpAttempt,
    mut candidates: mpsc::Receiver<Vec<SocketAddr>>,
    local: SocketAddr,
    correlation: u64,
) -> Result<SocketAddr> {
    let start = tokio::time::Instant::now();
    let mut next = start;
    let mut receiving = true;
    let mut buf = [0; PUNCH_SIZE + 1];
    tracing::debug!(correlation, socket = %attempt.socket.local_addr()?, "inbound rendezvous");
    let outcome = tokio::time::timeout(RENDEZVOUS_WINDOW, async {
        loop {
            tokio::select! {
                msg = candidates.recv(), if receiving => {
                    if let Some(endpoints) = msg {
                        let previous_count = attempt.admission.candidates().len();
                        for destination in endpoints {
                            let accepted = (!is_loopback(destination) || is_loopback(local))
                                && attempt.add_candidate(destination);
                            tracing::debug!(correlation, %destination, accepted, "candidate admission");
                        }
                        if attempt.admission.candidates().len() > previous_count {
                            next = tokio::time::Instant::now();
                        }
                    } else {
                        receiving = false;
                    }
                }
                _ = tokio::time::sleep_until(next), if !attempt.admission.candidates().is_empty() => {
                    for index in 0..attempt.admission.candidates().len() {
                        let destination = attempt.admission.candidates()[index];
                        let sender = attempt.send_punch(destination, PUNCH_PROBE).await;
                        tracing::trace!(correlation, destination = %destination, sent = sender.is_ok(), "acceptor probe");
                    }
                    let interval = if start.elapsed() < Duration::from_millis(INITIAL_PHASE_MS) {
                        INITIAL_INTERVAL_MS
                    } else {
                        ROUND_INTERVAL_MS
                    };
                    next = tokio::time::Instant::now() + Duration::from_millis(interval);
                }
                packet = attempt.socket.recv_from(&mut buf) => {
                    let (n, source) = packet?;
                    let accepted = Punch::from_bytes(&buf[..n], attempt.nonce).is_ok_and(|punch| {
                        if attempt.admission.candidates().is_empty() {
                            attempt.add_candidate(source)
                        } else {
                            punch.marker != PUNCH_CHOSEN && source.port() != 0 && attempt.admission.admit(source)
                        }
                    });
                    tracing::trace!(correlation, %source, n, accepted, "punch received by the acceptor");
                    if accepted {
                        attempt.send_punch(source, PUNCH_CHOSEN).await?;
                        tracing::debug!(correlation, %source, "inbound endpoint chosen");
                        return Ok(source);
                    }
                }
            }
        }
    }).await;
    if outcome.is_err() {
        tracing::debug!(correlation, "inbound rendezvous deadline expired");
    }
    outcome.context("punch deadline")?
}
