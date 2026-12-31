use super::control_flow::{load_identity, ControlSession, UdpPresence, HEARTBEAT_INTERVAL};
use crate::datapath::{DataPlane, LocalTap};
use crate::ethernet::{mac_for_vip, NodeAddr};
use crate::orchestration::inbound::{accept_inbound, AdmittedPeer, InboundCandidates};
use crate::protocol::control::{NetworkChange, NewConnection, PeerInfo, ServerMessage};
use crate::tunnel::netlink::InterfaceConfigurator;
use crate::tunnel::tap::{AnyTap, LinuxTap};
use crate::tunnel::TunnelConfig;
use anyhow::{ensure, Result};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::{atomic::AtomicBool, Arc};
use std::time::{Duration, Instant};
use tokio::task::{block_in_place, JoinSet};

fn tap_plane(fd: Option<i32>, rid: u64, vip: [u8; 4]) -> Result<Arc<DataPlane>> {
    let cfg = TunnelConfig::default();
    let mac = mac_for_vip(vip);
    let tap = match fd {
        Some(fd) => LinuxTap::inherited(fd)?,
        None => {
            let tap = LinuxTap::open(&cfg.interface_name)?;
            let name = tap.name();
            InterfaceConfigurator::set_mtu(name, cfg.mtu)?;
            InterfaceConfigurator::set_mac_address(name, mac)?;
            InterfaceConfigurator::set_ip_and_netmask(
                name,
                vip.into(),
                Ipv4Addr::new(255, 0, 0, 0),
            )?;
            InterfaceConfigurator::set_up(name)?;
            ensure!(
                InterfaceConfigurator::current_mac(name)? == mac,
                "wrong local MAC"
            );
            tap
        }
    };
    println!(
        "TAP_OK interface={} vip={}",
        tap.name(),
        Ipv4Addr::from(vip)
    );
    let local = LocalTap {
        device: Arc::new(AnyTap::Linux(tap)),
        mtu: cfg.mtu.into(),
    };
    Ok(Arc::new(DataPlane::new(
        NodeAddr::new(mac, vip),
        rid,
        Arc::new(local),
    )))
}

#[derive(Default)]
struct MemberTracker {
    nid: Option<[u8; 16]>,
    target: Option<(u64, [u8; 4])>,
    offline: bool,
    server: Option<[u8; 4]>,
}

impl MemberTracker {
    fn authorized(&self) -> Option<(u64, [u8; 4])> {
        self.target.filter(|_| !self.offline)
    }

    fn presence(&mut self, rid: u64, value: u32) {
        if self.target.is_some_and(|(id, _)| id == rid) {
            match value {
                0 => self.offline = true,
                1 | 5 => self.offline = false,
                _ => {}
            }
        }
    }

    fn member(&mut self, peer: &PeerInfo, name: &str, rid: u64) -> Result<()> {
        if peer.rid != rid && peer.rid != 0 && peer.name.eq_ignore_ascii_case(name) {
            if let Some(vip) = peer.vip {
                ensure!(
                    self.target.is_none_or(|(id, _)| id == peer.rid),
                    "more than one member has this name"
                );
                self.target = Some((peer.rid, vip));
            }
            if let Some(server) = peer.server {
                self.server = Some(server);
            }
            if let Some(value) = peer.presence {
                self.presence(peer.rid, value);
            }
        }
        Ok(())
    }

    fn update(
        &mut self,
        msg: ServerMessage,
        network: &str,
        name: &str,
        rid: u64,
        vip: [u8; 4],
    ) -> Result<Option<NewConnection>> {
        match msg {
            ServerMessage::Networks(n) => {
                if let Some(current) = n.vip {
                    ensure!(current == vip, "the address is not the one of the identity");
                }
                if let Some(r) = n.networks_list.iter().find(|r| r.name == network) {
                    self.nid = Some(r.nid);
                }
                for peer in n.peers {
                    if n.memberships
                        .iter()
                        .any(|a| Some(a.nid) == self.nid && a.rid == peer.rid)
                    {
                        self.member(&peer, name, rid)?;
                    }
                }
            }
            ServerMessage::NetworksChanges(c) => {
                for m in &c.changes {
                    if let NetworkChange::NetworkUpsert(r) = m {
                        if r.name == network {
                            self.nid = Some(r.nid);
                        }
                    }
                }
                for m in c.changes {
                    match m {
                        NetworkChange::MemberUpsert(m) if Some(m.nid) == self.nid => {
                            if let Some(p) = m.peer {
                                ensure!(m.rid == p.rid, "inconsistent RID");
                                self.member(&p, name, rid)?;
                            }
                        }
                        NetworkChange::Presence { rid, presence } => self.presence(rid, presence),
                        NetworkChange::MemberRemoved(m) if Some(m.nid) == self.nid => {
                            ensure!(m.target != rid, "the membership ended");
                            if self.target.is_some_and(|(id, _)| id == m.target) {
                                self.target = None;
                                self.server = None;
                                self.offline = false;
                            }
                        }
                        NetworkChange::NetworkDeleted(nid) if Some(nid) == self.nid => {
                            anyhow::bail!("the network was removed")
                        }
                        _ => {}
                    }
                }
            }
            ServerMessage::NewConnection(nc)
                if self.authorized().is_some_and(|(id, _)| nc.rid == id) =>
            {
                return Ok(Some(nc))
            }
            _ => {}
        }
        Ok(None)
    }
}

fn announce(
    session: &mut ControlSession,
    nc: &NewConnection,
) -> Result<(std::net::UdpSocket, u16)> {
    let hosts = session.ues_hosts().to_vec();
    let tcp_local_ip = session.session.r.local_addr()?.ip();
    let (socket, nonce, _) =
        crate::orchestration::inbound::announce_on(&hosts, tcp_local_ip, nc.cid, |payload| {
            session.send_broker(payload).map_err(anyhow::Error::from)
        })?;
    Ok((socket, nonce))
}

fn readable(session: &ControlSession) -> Result<bool> {
    let mut poll_fd = libc::pollfd {
        fd: session.session.r.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let n = unsafe { libc::poll(&mut poll_fd, 1, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(n > 0)
}

pub async fn run(
    data_dir: &Path,
    network: &str,
    password: &str,
    name: &str,
    fd: Option<i32>,
    initiate: bool,
) -> Result<()> {
    run_session(data_dir, network, password, name, fd, initiate, None).await
}

pub(crate) struct DaemonRun {
    pub context: Arc<crate::daemon::DaemonContext>,
    pub enet_only: bool,
}

pub(crate) async fn run_session(
    data_dir: &Path,
    network: &str,
    password: &str,
    name: &str,
    fd: Option<i32>,
    initiate: bool,
    daemon: Option<DaemonRun>,
) -> Result<()> {
    ensure!(!name.trim().is_empty(), "the name of the peer is empty");
    let id = load_identity(data_dir)?;
    let (session, response) = block_in_place(|| -> Result<_> {
        let mut session = ControlSession::open_attach(&id)?;
        session.send_login_attach(&id.name, 0)?;
        let response = session.join_network(
            network,
            crate::client::control_flow::JoinAccess::Password(password),
        )?;
        Ok((session, response))
    })?;
    println!("JOIN_OK rid={}", id.rid);
    let members = MemberTracker {
        nid: response.nid,
        ..MemberTracker::default()
    };
    let plane = tap_plane(fd, id.rid, id.vip)?;
    run_attached(
        session,
        members,
        (network, name),
        id,
        plane,
        initiate,
        daemon,
    )
    .await
}

async fn run_attached(
    mut session: ControlSession,
    mut members: MemberTracker,
    (network, name): (&str, &str),
    id: super::identity::DeviceIdentity,
    plane: Arc<DataPlane>,
    initiate: bool,
    daemon: Option<DaemonRun>,
) -> Result<()> {
    if let Some(d) = &daemon {
        d.context.install_official_plane(plane.clone()).await;
    }
    let reader = plane
        .clone()
        .spawn_tap_reader(Arc::new(AtomicBool::new(true)));
    let mut attempts = JoinSet::new();
    let mut inbound_candidates: Option<InboundCandidates> = None;
    let outcome = async {
        let mut presence = UdpPresence::new(session.ues_hosts())?;
        let mut next_status = Instant::now();
        let start = next_status;
        loop {
            ensure!(!plane.closing(), "the TAP interface failed");
            let mut reconnect = None;
            let mut recovery = false;
            for rid in plane.reap_dead() {
                recovery = true;
                if daemon.is_none() {
                    reconnect = members.authorized().filter(|(id, _)| *id == rid);
                }
                println!("PEER_OFFLINE rid={rid}");
            }
            let emit_status = Instant::now() >= next_status;
            if emit_status {
                block_in_place(|| session.send_keepalive())?;
                if block_in_place(|| presence.step()).is_some() {
                    println!("UES_OK");
                }
                next_status = Instant::now() + HEARTBEAT_INTERVAL;
            }
            if readable(&session)? {
                block_in_place(|| session.receive_one())?;
            }
            while let Some(msg) = session.take_pending() {
                if let Some(inbound) = inbound_candidates.as_mut() {
                    inbound.forward(&msg);
                }
                let previous = members.authorized();
                let offer = members.update(msg, network, name, id.rid, id.vip)?;
                if members.authorized() != previous {
                    if let Some((rid, _)) = previous {
                        attempts.shutdown().await;
                        inbound_candidates = None;
                        if let Some(d) = &daemon {
                            d.context.authorize_official_target(None).await;
                            d.context.forget_connection(rid);
                        }
                        if plane.remove(rid).is_some() {
                            println!("PEER_OFFLINE rid={rid}");
                        }
                    }
                    if let Some((rid, vip)) = members.authorized() {
                        println!(
                            "PEER_ROSTER rid={rid} vip={} broker={}",
                            Ipv4Addr::from(vip),
                            members.server.is_some()
                        );
                        if initiate {
                            reconnect = Some((rid, vip));
                        }
                    }
                }
                if let (Some(nc), Some((rid, vip))) = (offer, members.authorized()) {
                    println!("OFFER_RECEIVED rid={rid} source=inbound");
                    if daemon.is_none() && plane.link(rid).is_none() && attempts.is_empty() {
                        let revision = plane.admission_revision(rid)?;
                        let (socket, nonce) = block_in_place(|| announce(&mut session, &nc))?;
                        println!("OFFER rid={rid}");
                        let (inbound, candidates) = InboundCandidates::new(nc.cid);
                        let correlation = inbound.correlation();
                        inbound_candidates = Some(inbound);
                        let local = session.session.r.local_addr()?;
                        attempts.spawn(accept_inbound(
                            plane.clone(),
                            tokio::net::UdpSocket::from_std(socket)?,
                            nonce,
                            nc,
                            AdmittedPeer { vip, revision },
                            (candidates, local, correlation),
                            Instant::now(),
                        ));
                    }
                }
            }
            if let (Some((rid, vip)), Some(server)) = (reconnect, members.server) {
                if members.authorized() == reconnect
                    && attempts.is_empty()
                    && plane.link(rid).is_none()
                {
                    let target = crate::orchestration::DialTarget {
                        rid,
                        vip,
                        server,
                        port: crate::orchestration::CONTROL_PORT,
                        own_rid: id.rid,
                        name: id.name.clone(),
                        credential: id.credential.clone(),
                        server_key_modulus: Vec::new(),
                        relay_only: false,
                        prefer_direct: recovery,
                        is_acceptor: false,
                    };
                    if let Some(d) = &daemon {
                        d.context
                            .authorize_official_target(Some((target, d.enet_only)))
                            .await;
                        let ctx = d.context.clone();
                        attempts.spawn(async move {
                            ctx.connect_peer_via_broker(rid).await?;
                            Ok(())
                        });
                    } else {
                        let plane = plane.clone();
                        attempts.spawn(async move {
                            let orchestrator =
                                Arc::new(crate::orchestration::TransportOrchestrator::new());
                            println!("CONNECT_REQUEST rid={rid} source=rust recovery={recovery}");
                            let (_, transport) = orchestrator.connect(&plane, target).await?;
                            println!("PEER_CONNECTED rid={rid} source=rust transport={transport}");
                            Ok(())
                        });
                    }
                }
            }
            if emit_status {
                if let Some((rid, _)) = members.authorized() {
                    if let Some(p) = plane.link(rid).filter(|p| !p.dead) {
                        println!(
                            "PEER_STATUS t={} rid={rid} tx={} rx={} drops={}",
                            start.elapsed().as_secs(),
                            p.tx_bytes,
                            p.rx_bytes,
                            p.drops
                        );
                    }
                }
            }
            tokio::select! {
                signal_result = tokio::signal::ctrl_c() => {
                    signal_result?;
                    return Ok(());
                }
                Some(done) = attempts.join_next(), if !attempts.is_empty() => {
                    inbound_candidates = None;
                    if let Err(e) = done? {
                        eprintln!("The connection to the peer failed: {e:#}");
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
    }
    .await;
    attempts.shutdown().await;
    if let Some(d) = &daemon {
        d.context.tear_down_plane().await;
    }
    plane.close();
    for rid in plane.rids() {
        plane.remove(rid);
    }
    reader.abort();
    let _ = reader.await;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::orchestration::inbound::inbound_rendezvous;
    use crate::peer::direct_udp::{
        Punch, PunchRole, UdpAttempt, PUNCH_CHOSEN, PUNCH_PROBE, PUNCH_SIZE,
    };
    use crate::peer::secret::PeerSecret;
    use crate::protocol::control::{MemberRemoved, MemberUpsert, NetworkRole, NetworksChanges};
    use anyhow::Context;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "run by the harness nat_two_production"]
    async fn acceptor_cli_fixture_two_nats() -> Result<()> {
        let dir = std::path::PathBuf::from(
            std::env::var_os("TWO_NAT_FIXTURE").context("harness directory missing")?,
        );
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_ansi(false)
            .try_init();
        let broker = std::fs::read_to_string(dir.join("broker_b"))?;
        let modulus = std::fs::read(dir.join("modulus"))?;
        let key = crate::session::secure_session::PublicKey::init(&modulus)?;
        let id = crate::client::identity::DeviceIdentity {
            rid: 5_810_002,
            vip: [26, 21, 0, 2],
            server: [192, 0, 2, 2],
            name: "acceptor".into(),
            companion: [1; 16],
            credential: b"test-credential-2nat".to_vec(),
            legacy_credential: None,
        };
        let peer = PeerInfo {
            rid: 5_810_001,
            vip: Some([26, 21, 0, 1]),
            name: "initiator".into(),
            presence: Some(1),
            server: None,
        };
        let session = block_in_place(|| {
            let mut session = ControlSession::open_at(&broker, 5, id.rid, &id.credential, &key)?;
            let login =
                crate::protocol::control::build_login_payload(&id.name, 5, 0, Some(peer.rid))?;
            session.session.send(&login)?;
            session.receive_one()?;
            Ok::<_, anyhow::Error>(session)
        })?;
        ensure!(
            !session.ues_hosts().is_empty(),
            "the fixture has no UES hosts"
        );

        let mut members = MemberTracker {
            nid: Some([1; 16]),
            ..MemberTracker::default()
        };
        members.update(
            event(NetworkChange::MemberUpsert(MemberUpsert {
                nid: [1; 16],
                rid: peer.rid,
                role: Some(NetworkRole::Member),
                flags: Default::default(),
                peer: Some(peer.clone()),
            })),
            "fixture",
            &peer.name,
            id.rid,
            id.vip,
        )?;
        let plane = tap_plane(None, id.rid, id.vip)?;
        let udp = tokio::net::UdpSocket::bind((Ipv4Addr::from(id.vip), 35350)).await?;
        std::fs::write(dir.join("ready_cli_b"), "")?;
        let probe = async {
            let mut buf = [0u8; 256];
            let (n, source) = udp.recv_from(&mut buf).await?;
            ensure!(source.ip() == Ipv4Addr::from([26, 21, 0, 1]));
            ensure!(&buf[..n] == b"payload-A-into-B");
            ensure!(plane.link(peer.rid).is_some_and(|link| !link.dead));
            ensure!(udp.send_to(b"payload-B-into-A", source).await? == 16);
            println!("TWO_NAT_B_PAYLOAD_OK source={source} bytes_received={n} bytes_sent=16");
            while !dir.join("result_cli_a").exists() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            outcome = run_attached(
                session, members, ("fixture", &peer.name), id, plane.clone(), false, None,
            ) => outcome.and_then(|_| anyhow::bail!("loop ended before the proof")),
            outcome = tokio::time::timeout(Duration::from_secs(45), probe) => outcome?,
        }
    }

    fn event(change: NetworkChange) -> ServerMessage {
        ServerMessage::NetworksChanges(NetworksChanges {
            changes: vec![change],
            dropped: 0,
            first_error: None,
        })
    }

    #[tokio::test]
    async fn active_cid_candidate_gets_probe_from_acceptor_port() -> Result<()> {
        let accepting = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let source = accepting.local_addr()?;
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let destination = peer.local_addr()?;
        let mut members = MemberTracker {
            target: Some((2, [26, 0, 0, 2])),
            ..Default::default()
        };
        let offer = members
            .update(
                ServerMessage::NewConnection(NewConnection {
                    cid: 51,
                    rid: 2,
                    secret: PeerSecret::new(vec![9; 32])?,
                }),
                "test",
                "peer",
                1,
                [26, 0, 0, 1],
            )?
            .context("authorized offer")?;
        let msg = crate::protocol::control::UdpCandidates {
            cid: offer.cid,
            candidates: vec![destination],
            nonce: None,
        };
        let (mut inbound, candidates) = InboundCandidates::new(offer.cid);
        let mut attempt = UdpAttempt::new(accepting, PunchRole::Acceptor, 4)?;
        let correlation = inbound.correlation();
        let task = tokio::spawn(async move {
            inbound_rendezvous(&mut attempt, candidates, source, correlation).await
        });
        tokio::task::yield_now().await;
        inbound.forward(&ServerMessage::from_bytes(&msg.as_bytes())?);
        let mut bytes = [0; PUNCH_SIZE + 1];
        let received =
            tokio::time::timeout(Duration::from_millis(400), peer.recv_from(&mut bytes)).await;
        task.abort();
        let (n, sender) = received.context("the active candidate received no punch")??;
        assert_eq!(sender, source);
        assert_eq!(
            Punch::from_bytes(&bytes[..n], 4)?.marker,
            crate::peer::direct_udp::PUNCH_PROBE
        );
        Ok(())
    }

    #[tokio::test]
    async fn other_cid_and_duplicate_candidates_produce_no_probe() -> Result<()> {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let source = socket.local_addr()?;
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let (mut inbound, candidates) = InboundCandidates::new(17);
        let mut attempt = UdpAttempt::new(socket, PunchRole::Acceptor, 4)?;
        let correlation = inbound.correlation();
        let task = tokio::spawn(async move {
            inbound_rendezvous(&mut attempt, candidates, source, correlation).await
        });
        let msg = |cid, candidates| {
            ServerMessage::UdpCandidates(crate::protocol::control::UdpCandidates {
                cid,
                candidates,
                nonce: None,
            })
        };
        let mut buf = [0; PUNCH_SIZE + 1];
        inbound.forward(&msg(18, vec![stranger.local_addr()?]));
        inbound.forward(&msg(17, vec![]));
        assert!(
            tokio::time::timeout(Duration::from_millis(35), stranger.recv_from(&mut buf))
                .await
                .is_err()
        );
        inbound.forward(&msg(
            17,
            vec![
                "[::1]:3".parse()?,
                "0.0.0.0:19".parse()?,
                peer.local_addr()?,
            ],
        ));
        inbound.forward(&msg(17, vec![stranger.local_addr()?]));
        let (_, sender) =
            tokio::time::timeout(Duration::from_millis(400), peer.recv_from(&mut buf)).await??;
        assert_eq!(sender, source);
        assert!(
            tokio::time::timeout(Duration::from_millis(35), stranger.recv_from(&mut buf))
                .await
                .is_err()
        );
        task.abort();
        let _ = task.await;
        assert!(inbound.sender_closed());
        Ok(())
    }

    #[tokio::test]
    async fn acceptor_without_candidates_keeps_inbound_punch_and_checks_nonce() -> Result<()> {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let destination = socket.local_addr()?;
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let source = peer.local_addr()?;
        let (_inbound, candidates) = InboundCandidates::new(1);
        let mut attempt = UdpAttempt::new(socket, PunchRole::Acceptor, 4)?;
        let task = tokio::spawn(async move {
            inbound_rendezvous(&mut attempt, candidates, destination, 1).await
        });
        let mut punch = Punch {
            marker: PUNCH_PROBE,
            nonce: 3,
            local_port: source.port(),
            remote_port: destination.port(),
        };
        let mut buf = [0; PUNCH_SIZE + 1];
        peer.send_to(&punch.to_bytes(), destination).await?;
        assert!(
            tokio::time::timeout(Duration::from_millis(35), peer.recv_from(&mut buf))
                .await
                .is_err()
        );
        punch.nonce = 4;
        peer.send_to(&punch.to_bytes(), destination).await?;
        let (n, sender) =
            tokio::time::timeout(Duration::from_millis(400), peer.recv_from(&mut buf)).await??;
        assert_eq!(sender, destination);
        assert_eq!(Punch::from_bytes(&buf[..n], 4)?.marker, PUNCH_CHOSEN);
        assert_eq!(task.await??, source);
        Ok(())
    }

    #[tokio::test]
    async fn op7_mapped_endpoint_per_cid_uses_its_own_socket() -> Result<()> {
        let socket_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let socket_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let source_a = socket_a.local_addr()?;
        let source_b = socket_b.local_addr()?;
        let peer_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let peer_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let (mut inbound_a, candidates_a) = InboundCandidates::new(61);
        let (mut inbound_b, candidates_b) = InboundCandidates::new(62);
        let msg = |cid, endpoint| {
            ServerMessage::from_bytes(
                &crate::protocol::control::MappedEndpoint {
                    cid,
                    endpoint,
                    nonce: Some(8),
                }
                .as_bytes(),
            )
        };
        let event_a = msg(61, peer_a.local_addr()?)?;
        let event_b = msg(62, peer_b.local_addr()?)?;
        for event in [&event_b, &event_a] {
            inbound_a.forward(event);
            inbound_b.forward(event);
        }
        let mut attempt_a = UdpAttempt::new(socket_a, PunchRole::Acceptor, 4)?;
        let mut attempt_b = UdpAttempt::new(socket_b, PunchRole::Acceptor, 5)?;
        let correlation_a = inbound_a.correlation();
        let correlation_b = inbound_b.correlation();
        let task_a = tokio::spawn(async move {
            inbound_rendezvous(&mut attempt_a, candidates_a, source_a, correlation_a).await
        });
        let task_b = tokio::spawn(async move {
            inbound_rendezvous(&mut attempt_b, candidates_b, source_b, correlation_b).await
        });
        let mut a = [0; PUNCH_SIZE + 1];
        let mut b = [0; PUNCH_SIZE + 1];
        let (a_rx, b_rx) = tokio::time::timeout(Duration::from_millis(400), async {
            tokio::join!(peer_a.recv_from(&mut a), peer_b.recv_from(&mut b))
        })
        .await?;
        task_a.abort();
        task_b.abort();
        let (n_a, remote_a) = a_rx?;
        let (n_b, remote_b) = b_rx?;
        assert_eq!((remote_a, remote_b), (source_a, source_b));
        assert_eq!(Punch::from_bytes(&a[..n_a], 4)?.marker, PUNCH_PROBE);
        assert_eq!(Punch::from_bytes(&b[..n_b], 5)?.marker, PUNCH_PROBE);
        Ok(())
    }

    #[test]
    fn presence_and_removal_gate_new_offers() {
        let nid = [1; 16];
        let mut members = MemberTracker {
            nid: Some(nid),
            ..MemberTracker::default()
        };
        let mut send = |msg| {
            members
                .update(msg, "network", "peer", 5001, [26, 0, 0, 1])
                .unwrap()
        };
        let member = |nid| {
            event(NetworkChange::MemberUpsert(MemberUpsert {
                nid,
                rid: 5002,
                role: Some(NetworkRole::Member),
                flags: Default::default(),
                peer: Some(PeerInfo {
                    rid: 5002,
                    vip: Some([26, 0, 0, 2]),
                    name: "peer".into(),
                    presence: Some(1),
                    server: None,
                }),
            }))
        };
        let offer = || {
            ServerMessage::NewConnection(NewConnection {
                rid: 5002,
                cid: 10,
                secret: PeerSecret::new(vec![9; 32]).unwrap(),
            })
        };
        let presence = |rid, presence| event(NetworkChange::Presence { rid, presence });
        send(member([2; 16]));
        assert!(send(offer()).is_none());
        send(member(nid));
        send(presence(5003, 0));
        assert!(send(offer()).is_some());
        send(presence(5002, 0));
        assert!(send(offer()).is_none());
        send(presence(5002, 5));
        assert!(send(offer()).is_some());
        send(event(NetworkChange::MemberRemoved(MemberRemoved {
            nid,
            target: 5002,
            author: None,
        })));
        send(presence(5002, 1));
        assert!(send(offer()).is_none());
        send(member(nid));
        assert!(send(offer()).is_some());
    }
}
