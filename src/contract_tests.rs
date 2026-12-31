use crate::client::control_flow::{load_identity, save_identity};
use crate::client::identity::DeviceIdentity;
use crate::daemon::ipc::{
    AttemptSummary, Channel, ChatEntry, ChatEntryKind, ChatSummary, ControlPhase, FirewallState,
    IpcCommand, IpcResponse, MemberRole, MemberState, Membership, NetworkAction, PeerPolicy,
    PeerTraffic, Presence, PresencePeer, PublicNetwork, TransportMeasurement, TransportMode,
    VpnState,
};
use crate::datapath::PeerLinkSnapshot;
use std::collections::BTreeMap;

fn sample_view() -> PeerLinkSnapshot {
    PeerLinkSnapshot {
        route: Some("TCP".to_string()),
        rid: 4242,
        own_rid: 1717,
        peer_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        vip: [26, 1, 2, 3],
        version: 8,
        rx_bytes: 100,
        tx_bytes: 200,
        drops: 3,
        queue_occupancy: 4,
        peak_queue_occupancy: 5,
        full_queue_drops: 6,
        closed_queue_drops: 7,
        dead: false,
        rtt_us: Some(1500),
        connected_ms: 60_000,
    }
}

fn command_samples() -> Vec<IpcCommand> {
    vec![
        IpcCommand::SwitchPower { enable: true },
        IpcCommand::JoinNetwork {
            network_name: "net".to_string(),
            password: "pw".to_string(),
        },
        IpcCommand::CreateNetwork {
            network_name: "net".to_string(),
            password: "pw".to_string(),
        },
        IpcCommand::Disconnect,
        IpcCommand::LeaveNetwork { network_id: 7 },
        IpcCommand::LeaveNetworkByNid {
            nid: "00ff".to_string(),
        },
        IpcCommand::DeleteNetworkByNid {
            nid: "00ff".to_string(),
        },
        IpcCommand::EnumNetworks,
        IpcCommand::GetNodeInfo { node_id: 9 },
        IpcCommand::QueryStatus,
        IpcCommand::ManageNetwork {
            action: NetworkAction::PromoteAdmin,
            network_id: 11,
            target_rid: Some(12),
            password: None,
        },
        IpcCommand::SearchNetworks {
            query: "q".to_string(),
            cursor: 3,
        },
        IpcCommand::ManageNetworkKick {
            nid: 1,
            target_rid: 2,
        },
        IpcCommand::ManageNetworkPromote {
            nid: 1,
            target_rid: 2,
        },
        IpcCommand::ManageNetworkDemote {
            nid: 1,
            target_rid: 2,
        },
        IpcCommand::ManageNetworkDelete { nid: 1 },
        IpcCommand::AddPeer {
            rid: 5,
            nid: [1; 16],
        },
        IpcCommand::RemovePeer { rid: 5 },
        IpcCommand::ListPeers,
        IpcCommand::PeerSessionStatus { rid: 5 },
        IpcCommand::InitiatePeerHandshake { rid: 5 },
        IpcCommand::SendPeerData {
            rid: 5,
            data: vec![1, 2],
        },
        IpcCommand::ConnectPeer {
            rid: 5,
            nid: [2; 16],
            addr: "1.2.3.4:5".to_string(),
        },
        IpcCommand::OpenPeerLink {
            addr: "1.2.3.4:5".to_string(),
            rid: 5,
            own_rid: 6,
            vip: [26, 0, 0, 1],
            secret: vec![9, 8],
            listen: true,
        },
        IpcCommand::ClosePeerLink { rid: 5 },
        IpcCommand::ConnectPeerViaBroker { rid: 5 },
        IpcCommand::OutboundAttempts,
        IpcCommand::PresenceSnapshot,
        IpcCommand::DataPlaneStatus,
        IpcCommand::NodeAddress,
        IpcCommand::PeerDetail { rid: 5 },
        IpcCommand::SetPeerTransport {
            rid: 5,
            mode: TransportMode::Enet,
        },
        IpcCommand::RenameDevice {
            name: "new name".to_string(),
        },
        IpcCommand::ReadChat {
            chat: 8,
            older: true,
        },
        IpcCommand::SendChatMessage {
            chat: 8,
            text: "hi".to_string(),
            reply_to: None,
        },
        IpcCommand::OpenPrivateChat { rid: 5 },
        IpcCommand::SendChatMessage {
            chat: 8,
            text: "hi".to_string(),
            reply_to: Some(9),
        },
        IpcCommand::JoinWithoutPassword {
            network_name: "net".to_string(),
            public: true,
        },
        IpcCommand::ManageNetworkApprove {
            nid: 1,
            target_rid: 2,
        },
        IpcCommand::ManageNetworkMute {
            nid: 1,
            target_rid: 2,
            mute: true,
        },
        IpcCommand::UpdateNetwork {
            nid: 1,
            ask_to_join: true,
            closed: false,
            password: None,
        },
        IpcCommand::SwitchNetwork {
            nid: u128::MAX,
            enable: false,
        },
        IpcCommand::BlockUser {
            rid: 5,
            block: true,
        },
        IpcCommand::EditChatMessage {
            chat: 8,
            message: 9,
            text: "hi".to_string(),
        },
        IpcCommand::DeleteChatMessage {
            chat: 8,
            message: 9,
        },
        IpcCommand::ReportChatMessage {
            chat: 8,
            message: 9,
            reason: crate::protocol::chat::ReportReason::ChildAbuse,
            text: String::new(),
        },
        IpcCommand::SetFirewall {
            rules: crate::firewall::FirewallRules {
                mode: crate::firewall::FirewallMode::Custom,
                ports: vec![PORTS],
            },
        },
    ]
}

const PORTS: crate::firewall::PortRule = crate::firewall::PortRule {
    protocol: crate::firewall::PortProtocol::Udp,
    first: 27015,
    last: 27030,
};

fn response_samples() -> Vec<IpcResponse> {
    let mut network_ids = BTreeMap::new();
    network_ids.insert("net".to_string(), 77u64);
    vec![
        IpcResponse::Success {
            message: "ok".to_string(),
        },
        IpcResponse::Error {
            code: 4,
            message: "bad".to_string(),
        },
        IpcResponse::Status {
            connected: true,
            virtual_ip: Some("26.1.2.3".to_string()),
            active_network: None,
            peers_online: 2,
            control_session: Some("SessionActive".to_string()),
        },
        IpcResponse::PresenceSnapshot {
            powered: true,
            control_session: Some("SessionActive".to_string()),
            active_network: Some("net".to_string()),
            active_network_id: Some(77),
            network_ids,
            memberships: vec![Membership {
                name: "net".to_string(),
                nid: "00ff".to_string(),
                id: 77,
                peers: vec![5],
                role: MemberRole::Admin,
                ask_to_join: true,
                closed: false,
                public: false,
                muted: false,
                off: false,
                members: vec![MemberState {
                    rid: 6,
                    name: Some("new".to_string()),
                    role: MemberRole::Pending,
                    muted: false,
                    off: false,
                }],
            }],
            networks: vec!["net".to_string()],
            peers: vec![PresencePeer {
                rid: 5,
                name: Some("peer".to_string()),
                vip: Some("26.0.0.5".to_string()),
                listed: true,
                presence: Presence::Online,
                channel: Channel::Authenticated,
                route: Some("ENET".to_string()),
                traffic: Some(PeerTraffic {
                    rx_bytes: 1,
                    tx_bytes: 2,
                }),
                last_error: None,
                rtt_us: Some(1500),
                connected_ms: Some(60_000),
                policy: PeerPolicy {
                    mode: TransportMode::Automatic,
                    paused: true,
                    dialing: true,
                    failures: 2,
                    retry_in_ms: Some(3000),
                    measurements: vec![TransportMeasurement {
                        transport: "ENET".to_string(),
                        rtt_us: Some(1500),
                        spread_us: Some(200),
                        samples: 8,
                        age_ms: Some(10),
                        early_losses: 1,
                    }],
                },
                blocked: true,
            }],
            virtual_ip: Some("26.1.2.3".to_string()),
            virtual_mac: Some([2, 0, 0, 0, 0, 1]),
            plane: Some(serde_json::json!({"quadros_lidos": 1})),
            own_rid: Some(1717),
            own_name: Some("me".to_string()),
            broker_rtt_us: Some(900),
            vpn: VpnState {
                enabled: true,
                control: ControlPhase::Online,
                error: Some("x".to_string()),
            },
            chats: vec![ChatSummary {
                id: 8,
                name: "net".to_string(),
                nid: Some("00ff".to_string()),
                rid: None,
                unread: true,
                revision: 2,
            }],
            firewall: Some(FirewallState {
                mode: crate::firewall::FirewallMode::Protected,
                ports: vec![PORTS],
                decided: true,
                system: Some(crate::firewall::SystemFirewall::Ufw),
                system_allows: Some(false),
            }),
        },
        IpcResponse::ChatMessages {
            chat: 8,
            more: true,
            revision: 2,
            messages: vec![ChatEntry {
                id: 9,
                sent_ms: 1_640_995_200_000,
                author: 5,
                own: false,
                name: Some("peer".to_string()),
                kind: ChatEntryKind::Text,
                text: "hi".to_string(),
                reply_to: Some(8),
                edited: true,
                deleted: false,
                blocked: true,
            }],
        },
        IpcResponse::NetworkList {
            networks: vec!["net".to_string()],
        },
        IpcResponse::NodeInfo {
            node_id: 9,
            virtual_ip: None,
            online: false,
        },
        IpcResponse::NetworkSearchResults {
            networks: vec![PublicNetwork {
                name: "net".to_string(),
                member_count: 4,
            }],
            next_cursor: 8,
        },
        IpcResponse::NetworkActionResult {
            success: true,
            message: "done".to_string(),
            network_id: Some(3),
        },
        IpcResponse::PeerList { peers: vec![5, 6] },
        IpcResponse::PeerSessionStatus {
            rid: 5,
            state: "Established".to_string(),
            transport_type: Some("DirectTcp".to_string()),
        },
        IpcResponse::OutboundAttempts {
            attempts: vec![AttemptSummary {
                rid: 5,
                state: "pending".to_string(),
                transport: Some("tcp".to_string()),
                failure: Some("x".to_string()),
                seconds: 2,
            }],
        },
        IpcResponse::NodeAddress {
            virtual_ip: Some("26.1.2.3".to_string()),
            virtual_mac: Some([2, 0, 0, 0, 0, 1]),
            plane_operational: true,
        },
        IpcResponse::PeerDetail {
            rid: 5,
            session_state: Some("Established".to_string()),
            transport_type: None,
            data_plane: Some(sample_view()),
            plane_operational: true,
        },
        IpcResponse::DataPlaneStatus {
            tap: "rustmin0".to_string(),
            own_rid: 1717,
            links: vec![sample_view()],
            frames_read: 1,
            frames_written: 2,
            frames_dispatched: 3,
            invalid_frames: 4,
            link_drops: 5,
            tap_drops: 6,
        },
    ]
}

const COMMAND_JSON: &[&str] = &[
    r#"{"SwitchPower":{"enable":true}}"#,
    r#"{"JoinNetwork":{"network_name":"net","password":"pw"}}"#,
    r#"{"CreateNetwork":{"network_name":"net","password":"pw"}}"#,
    r#""Disconnect""#,
    r#"{"LeaveNetwork":{"network_id":7}}"#,
    r#"{"LeaveNetworkByNid":{"nid":"00ff"}}"#,
    r#"{"DeleteNetworkByNid":{"nid":"00ff"}}"#,
    r#""EnumNetworks""#,
    r#"{"GetNodeInfo":{"node_id":9}}"#,
    r#""QueryStatus""#,
    r#"{"ManageNetwork":{"action":"PromoteAdmin","network_id":11,"target_rid":12,"password":null}}"#,
    r#"{"SearchNetworks":{"query":"q","cursor":3}}"#,
    r#"{"ManageNetworkKick":{"nid":1,"target_rid":2}}"#,
    r#"{"ManageNetworkPromote":{"nid":1,"target_rid":2}}"#,
    r#"{"ManageNetworkDemote":{"nid":1,"target_rid":2}}"#,
    r#"{"ManageNetworkDelete":{"nid":1}}"#,
    r#"{"AddPeer":{"rid":5,"nid":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]}}"#,
    r#"{"RemovePeer":{"rid":5}}"#,
    r#""ListPeers""#,
    r#"{"PeerSessionStatus":{"rid":5}}"#,
    r#"{"InitiatePeerHandshake":{"rid":5}}"#,
    r#"{"SendPeerData":{"rid":5,"data":[1,2]}}"#,
    r#"{"ConnectPeer":{"rid":5,"nid":[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],"addr":"1.2.3.4:5"}}"#,
    r#"{"ConectarPar":{"addr":"1.2.3.4:5","rid":5,"rid_proprio":6,"vip":[26,0,0,1],"segredo":[9,8],"escutar":true}}"#,
    r#"{"DesconectarPar":{"rid":5}}"#,
    r#"{"ConectarParViaBroker":{"rid":5}}"#,
    r#""EstadoConexoes""#,
    r#""PresenceSnapshot""#,
    r#""EstadoPlano""#,
    r#""NodeAddress""#,
    r#"{"PeerDetail":{"rid":5}}"#,
    r#"{"SetPeerTransport":{"rid":5,"mode":"enet"}}"#,
    r#"{"RenameDevice":{"name":"new name"}}"#,
    r#"{"ReadChat":{"chat":8,"older":true}}"#,
    r#"{"SendChatMessage":{"chat":8,"text":"hi"}}"#,
    r#"{"OpenPrivateChat":{"rid":5}}"#,
    r#"{"SendChatMessage":{"chat":8,"text":"hi","reply_to":9}}"#,
    r#"{"JoinWithoutPassword":{"network_name":"net","public":true}}"#,
    r#"{"ManageNetworkApprove":{"nid":1,"target_rid":2}}"#,
    r#"{"ManageNetworkMute":{"nid":1,"target_rid":2,"mute":true}}"#,
    r#"{"UpdateNetwork":{"nid":1,"ask_to_join":true,"closed":false,"password":null}}"#,
    r#"{"SwitchNetwork":{"nid":340282366920938463463374607431768211455,"enable":false}}"#,
    r#"{"BlockUser":{"rid":5,"block":true}}"#,
    r#"{"EditChatMessage":{"chat":8,"message":9,"text":"hi"}}"#,
    r#"{"DeleteChatMessage":{"chat":8,"message":9}}"#,
    r#"{"ReportChatMessage":{"chat":8,"message":9,"reason":"child_abuse","text":""}}"#,
    r#"{"SetFirewall":{"rules":{"mode":"custom","ports":[{"protocol":"udp","first":27015,"last":27030}]}}}"#,
];

const RESPONSE_JSON: &[&str] = &[
    r#"{"Success":{"message":"ok"}}"#,
    r#"{"Error":{"code":4,"message":"bad"}}"#,
    r#"{"Status":{"connected":true,"virtual_ip":"26.1.2.3","active_network":null,"peers_online":2,"control_session":"SessionActive"}}"#,
    r#"{"PresenceSnapshot":{"powered":true,"control_session":"SessionActive","active_network":"net","active_network_id":77,"network_ids":{"net":77},"memberships":[{"name":"net","nid":"00ff","id":77,"peers":[5],"role":"admin","ask_to_join":true,"closed":false,"public":false,"muted":false,"off":false,"members":[{"rid":6,"name":"new","role":"pending","muted":false,"off":false}]}],"networks":["net"],"peers":[{"rid":5,"name":"peer","vip":"26.0.0.5","listed":true,"presence":"online","channel":"authenticated","route":"ENET","traffic":{"rx_bytes":1,"tx_bytes":2},"last_error":null,"rtt_us":1500,"connected_ms":60000,"policy":{"mode":"automatic","paused":true,"dialing":true,"failures":2,"retry_in_ms":3000,"measurements":[{"transport":"ENET","rtt_us":1500,"spread_us":200,"samples":8,"age_ms":10,"early_losses":1}]},"blocked":true}],"virtual_ip":"26.1.2.3","virtual_mac":[2,0,0,0,0,1],"plano":{"quadros_lidos":1},"own_rid":1717,"own_name":"me","broker_rtt_us":900,"vpn":{"enabled":true,"control":"online","error":"x"},"chats":[{"id":8,"name":"net","nid":"00ff","rid":null,"unread":true,"revision":2}],"firewall":{"mode":"protected","ports":[{"protocol":"udp","first":27015,"last":27030}],"decided":true,"system":"ufw","system_allows":false}}}"#,
    r#"{"ChatMessages":{"chat":8,"more":true,"revision":2,"messages":[{"id":9,"sent_ms":1640995200000,"author":5,"own":false,"name":"peer","kind":"text","text":"hi","reply_to":8,"edited":true,"deleted":false,"blocked":true}]}}"#,
    r#"{"NetworkList":{"networks":["net"]}}"#,
    r#"{"NodeInfo":{"node_id":9,"virtual_ip":null,"online":false}}"#,
    r#"{"NetworkSearchResults":{"networks":[{"name":"net","member_count":4}],"next_cursor":8}}"#,
    r#"{"NetworkActionResult":{"success":true,"message":"done","network_id":3}}"#,
    r#"{"PeerList":{"peers":[5,6]}}"#,
    r#"{"PeerSessionStatus":{"rid":5,"state":"Established","transport_type":"DirectTcp"}}"#,
    r#"{"ConexoesEstado":{"conexoes":[{"rid":5,"estado":"pending","transporte":"tcp","falha":"x","segundos":2}]}}"#,
    r#"{"NodeAddress":{"virtual_ip":"26.1.2.3","virtual_mac":[2,0,0,0,0,1],"plane_operational":true}}"#,
    r#"{"PeerDetail":{"rid":5,"session_state":"Established","transport_type":null,"data_plane":{"rota":"TCP","rid":4242,"rid_proprio":1717,"mac_peer":[2,17,34,51,68,85],"vip":[26,1,2,3],"versao":8,"rx_bytes":100,"tx_bytes":200,"descartados":3,"fila_ocupacao":4,"fila_pico_observado":5,"fila_cheia":6,"fila_fechada":7,"morto":false,"rtt_us":1500,"connected_ms":60000},"plane_operational":true}}"#,
    r#"{"PlanoEstado":{"tap":"rustmin0","rid_proprio":1717,"pares":[{"rota":"TCP","rid":4242,"rid_proprio":1717,"mac_peer":[2,17,34,51,68,85],"vip":[26,1,2,3],"versao":8,"rx_bytes":100,"tx_bytes":200,"descartados":3,"fila_ocupacao":4,"fila_pico_observado":5,"fila_cheia":6,"fila_fechada":7,"morto":false,"rtt_us":1500,"connected_ms":60000}],"quadros_lidos":1,"quadros_escritos":2,"quadros_despachados":3,"arquivos_invalidos":4,"descartados_par":5,"descartados_tap":6}}"#,
];

const CONFIG_TOML: &str = r#"version = "0.1.0"
auto_connect = true
log_level = "info"

[interface]
tunnel_type = "Tap"
interface_name = "rustmin0"
mtu = 1500
local_ip = "26.1.2.3"
remote_ip = "26.0.0.1"
subnet = "26.0.0.0/8"
mac_address = [
    2,
    0,
    0,
    0,
    0,
    1,
]
mock_mode = false

[discovery]
doh_endpoint = "doh.example"
resolvers = [
    "1.1.1.1",
    "8.8.8.8",
    "9.9.9.9",
]
ros_hostname = "ros.example"

[crypto]
enabled = true
compression = false

[transport]
channel_type = "TcpDirect"
max_packet_size = 1400
priority = 0
compression = false
encryption = true

[transport.connect_timeout]
secs = 5
nanos = 0

[transport.keepalive_interval]
secs = 10
nanos = 0

[server]
address = "148.113.190.78"
port = 17301

[identity]
device_id = "radmin-device"
password = "radmin-password"
"#;

const IDENTITY_TEXT: &str = "rid=1001\nvip=26.43.60.77\nservidor=203.0.113.4\nnome=node-a\ncompanion=0102030405060708090a0b0c0d0e0f10\ncredencial=7365637265742d6372656421\nlegada=6c6567616379\n";

const CLI_SURFACE: &str = "rustmin [config:c]
rustmin status []
rustmin peer []
rustmin peer list []
rustmin peer show [-:-]
rustmin peer transport [-:- -:-]
rustmin peer connect [-:-]
rustmin peer disconnect [-:-]
rustmin interface [mock:- name:n]
rustmin connect [mock:- server:s]
rustmin disconnect []
rustmin config [generate:-]
rustmin join [ask:- network:n password-stdin:- password:p public:-]
rustmin join-session [data-dir:- initiate:- network:n peer:- tap-fd:-]
rustmin rename [-:-]
rustmin chat []
rustmin chat list []
rustmin chat read [-:- older:-]
rustmin chat send [-:- -:-]
rustmin chat block [-:-]
rustmin chat unblock [-:-]
rustmin network []
rustmin network search [-:-]
rustmin network show [-:-]
rustmin network approve [-:- -:-]
rustmin network remove [-:- -:-]
rustmin network promote [-:- -:-]
rustmin network demote [-:- -:-]
rustmin network mute [-:- -:-]
rustmin network unmute [-:- -:-]
rustmin network set [-:- closed:- new-password:- password-stdin:- requests:-]
rustmin network on [-:-]
rustmin network off [-:-]
rustmin firewall []
rustmin firewall show []
rustmin firewall protected []
rustmin firewall ports [-:-]
rustmin firewall unrestricted [yes:-]
rustmin leave [network:n]
rustmin list []
rustmin start [data-dir:- enet-only:- peer:- tap-fd:-]
rustmin stop []
rustmin register [data-dir:- name:n server:-]
rustmin attach [data-dir:-]";

fn sample_identity() -> DeviceIdentity {
    DeviceIdentity {
        rid: 1001,
        vip: [26, 43, 60, 77],
        server: [203, 0, 113, 4],
        name: "node-a".to_string(),
        companion: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        credential: b"secret-cred!".to_vec(),
        legacy_credential: Some(b"legacy".to_vec()),
    }
}

fn cli_surface() -> String {
    use clap::CommandFactory;
    fn describe(cmd: &clap::Command, prefix: &str, out: &mut Vec<String>) {
        let mut flags: Vec<String> = cmd
            .get_arguments()
            .filter(|a| a.get_id() != "help")
            .map(|a| {
                format!(
                    "{}:{}",
                    a.get_long().unwrap_or("-"),
                    a.get_short()
                        .map(String::from)
                        .unwrap_or_else(|| "-".to_string())
                )
            })
            .collect();
        flags.sort();
        out.push(format!(
            "{}{} [{}]",
            prefix,
            cmd.get_name(),
            flags.join(" ")
        ));
        for sub in cmd.get_subcommands().filter(|s| s.get_name() != "help") {
            describe(sub, &format!("{}{} ", prefix, cmd.get_name()), out);
        }
    }
    let mut out = Vec::new();
    describe(&crate::cli::Cli::command(), "", &mut out);
    out.join("\n")
}

#[test]
fn ipc_command_json_is_pinned() {
    let samples = command_samples();
    assert_eq!(samples.len(), COMMAND_JSON.len());
    for (sample, expected) in samples.iter().zip(COMMAND_JSON) {
        assert_eq!(&serde_json::to_string(sample).unwrap(), expected);
        let decoded: IpcCommand = serde_json::from_str(expected).unwrap();
        assert_eq!(&decoded, sample);
        let framed = sample.serialize().unwrap();
        assert_eq!(&IpcCommand::deserialize(&framed).unwrap(), sample);
    }
}

#[test]
fn ipc_response_json_is_pinned() {
    let samples = response_samples();
    assert_eq!(samples.len(), RESPONSE_JSON.len());
    for (sample, expected) in samples.iter().zip(RESPONSE_JSON) {
        assert_eq!(&serde_json::to_string(sample).unwrap(), expected);
        let decoded: IpcResponse = serde_json::from_str(expected).unwrap();
        assert_eq!(&decoded, sample);
    }
}

#[test]
fn config_toml_round_trip_keeps_keys() {
    let parsed: crate::config::Config = toml::from_str(CONFIG_TOML).unwrap();
    assert_eq!(toml::to_string_pretty(&parsed).unwrap(), CONFIG_TOML);
}

#[test]
fn default_config_toml_parses_with_pinned_keys() {
    let text = toml::to_string_pretty(&crate::config::Config::default()).unwrap();
    for key in [
        "auto_connect",
        "log_level",
        "[interface]",
        "tunnel_type = \"Tap\"",
        "[discovery]",
        "[crypto]",
        "channel_type = \"TcpDirect\"",
        "[server]",
        "[identity]",
    ] {
        assert!(text.contains(key), "missing {key}");
    }
}

#[test]
fn identity_text_format_is_pinned() {
    let identity = sample_identity();
    let mut written = Vec::new();
    identity.write_to(&mut written).unwrap();
    assert_eq!(String::from_utf8(written).unwrap(), IDENTITY_TEXT);
    assert!(DeviceIdentity::parse(IDENTITY_TEXT).unwrap() == identity);
}

#[cfg(unix)]
#[test]
fn identity_file_round_trip_keeps_name_and_keys() {
    let dir = std::env::temp_dir().join(format!("radmin-contract-identity-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let identity = sample_identity();
    save_identity(&dir, &identity).unwrap();
    let text = std::fs::read_to_string(dir.join("identity")).unwrap();
    assert_eq!(text, IDENTITY_TEXT);
    assert!(load_identity(&dir).unwrap() == identity);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_names_and_flags_are_pinned() {
    use clap::CommandFactory;
    crate::cli::Cli::command().debug_assert();
    assert_eq!(cli_surface(), CLI_SURFACE);
}

#[test]
fn the_help_of_every_command_is_in_english() {
    use clap::CommandFactory;
    fn check(cmd: &mut clap::Command, path: &str) {
        let path = format!("{path} {}", cmd.get_name());
        assert!(cmd.get_about().is_some(), "{path}: no description");
        let help = cmd.render_long_help().to_string();
        assert!(help.is_ascii(), "{path}: {help}");
        for word in help
            .to_lowercase()
            .split(|c: char| !c.is_ascii_alphabetic())
        {
            let portuguese = [
                "de", "da", "para", "com", "em", "um", "uma", "rede", "senha",
            ];
            assert!(!portuguese.contains(&word), "{path}: {word:?} in {help}");
        }
        for sub in cmd.get_subcommands_mut() {
            check(sub, &path);
        }
    }
    let mut cli = crate::cli::Cli::command();
    cli.build();
    check(&mut cli, "");
}
