use rustmin_gui::backend::wire::{
    decode_response, FirewallMode, FirewallRules, IpcCommand, IpcResponse, MemberRole,
    PortProtocol, PortRule, ReportReason, TransportMode,
};
use rustmin_gui::preferences::{
    self, Language, Preferences, Scheme, StartupMode, WindowMode, WindowSize,
};
use serde_json::Value;

fn command_json(cmd: &IpcCommand) -> String {
    serde_json::to_string(cmd).unwrap()
}

#[test]
fn every_gui_command_serializes_to_the_pinned_json() {
    let cases: Vec<(IpcCommand, &str, u16)> = vec![
        (
            IpcCommand::SwitchPower { enable: true },
            r#"{"SwitchPower":{"enable":true}}"#,
            0x03ec,
        ),
        (IpcCommand::QueryStatus, r#""QueryStatus""#, 0x03f6),
        (
            IpcCommand::PresenceSnapshot,
            r#""PresenceSnapshot""#,
            0x0410,
        ),
        (
            IpcCommand::GetNodeInfo { node_id: 7 },
            r#"{"GetNodeInfo":{"node_id":7}}"#,
            0x03f2,
        ),
        (IpcCommand::NodeAddress, r#""NodeAddress""#, 0x0407),
        (IpcCommand::EnumNetworks, r#""EnumNetworks""#, 0x03f1),
        (
            IpcCommand::JoinNetwork {
                network_name: "net".into(),
                password: "fixture".into(),
            },
            r#"{"JoinNetwork":{"network_name":"net","password":"fixture"}}"#,
            0x03ed,
        ),
        (
            IpcCommand::CreateNetwork {
                network_name: "net".into(),
                password: "fixture".into(),
            },
            r#"{"CreateNetwork":{"network_name":"net","password":"fixture"}}"#,
            0x03ee,
        ),
        (
            IpcCommand::LeaveNetwork { network_id: 9 },
            r#"{"LeaveNetwork":{"network_id":9}}"#,
            0x03f0,
        ),
        (
            IpcCommand::LeaveNetworkByNid { nid: "00ab".into() },
            r#"{"LeaveNetworkByNid":{"nid":"00ab"}}"#,
            0x03f0,
        ),
        (
            IpcCommand::DeleteNetworkByNid { nid: "00ab".into() },
            r#"{"DeleteNetworkByNid":{"nid":"00ab"}}"#,
            0x03f0,
        ),
        (
            IpcCommand::SearchNetworks {
                query: "q".into(),
                cursor: 3,
            },
            r#"{"SearchNetworks":{"query":"q","cursor":3}}"#,
            0x03f8,
        ),
        (IpcCommand::Disconnect, r#""Disconnect""#, 0x03ef),
        (IpcCommand::ListPeers, r#""ListPeers""#, 0x03ff),
        (
            IpcCommand::PeerSessionStatus { rid: 5 },
            r#"{"PeerSessionStatus":{"rid":5}}"#,
            0x0400,
        ),
        (
            IpcCommand::RenameDevice {
                name: "new name".into(),
            },
            r#"{"RenameDevice":{"name":"new name"}}"#,
            0x0412,
        ),
        (
            IpcCommand::ReadChat {
                chat: 8,
                older: true,
            },
            r#"{"ReadChat":{"chat":8,"older":true}}"#,
            0x0413,
        ),
        (
            IpcCommand::SendChatMessage {
                chat: 8,
                text: "hi".into(),
                reply_to: None,
            },
            r#"{"SendChatMessage":{"chat":8,"text":"hi"}}"#,
            0x0414,
        ),
        (
            IpcCommand::SendChatMessage {
                chat: 8,
                text: "hi".into(),
                reply_to: Some(9),
            },
            r#"{"SendChatMessage":{"chat":8,"text":"hi","reply_to":9}}"#,
            0x0414,
        ),
        (
            IpcCommand::JoinWithoutPassword {
                network_name: "net".into(),
                public: true,
            },
            r#"{"JoinWithoutPassword":{"network_name":"net","public":true}}"#,
            0x0416,
        ),
        (
            IpcCommand::ManageNetworkKick {
                nid: 1,
                target_rid: 2,
            },
            r#"{"ManageNetworkKick":{"nid":1,"target_rid":2}}"#,
            0x03f9,
        ),
        (
            IpcCommand::ManageNetworkPromote {
                nid: 1,
                target_rid: 2,
            },
            r#"{"ManageNetworkPromote":{"nid":1,"target_rid":2}}"#,
            0x03fa,
        ),
        (
            IpcCommand::ManageNetworkDemote {
                nid: 1,
                target_rid: 2,
            },
            r#"{"ManageNetworkDemote":{"nid":1,"target_rid":2}}"#,
            0x03fb,
        ),
        (
            IpcCommand::ManageNetworkApprove {
                nid: 1,
                target_rid: 2,
            },
            r#"{"ManageNetworkApprove":{"nid":1,"target_rid":2}}"#,
            0x0417,
        ),
        (
            IpcCommand::ManageNetworkMute {
                nid: 1,
                target_rid: 2,
                mute: true,
            },
            r#"{"ManageNetworkMute":{"nid":1,"target_rid":2,"mute":true}}"#,
            0x0418,
        ),
        (
            IpcCommand::UpdateNetwork {
                nid: 1,
                ask_to_join: true,
                closed: false,
                password: None,
            },
            r#"{"UpdateNetwork":{"nid":1,"ask_to_join":true,"closed":false,"password":null}}"#,
            0x0419,
        ),
        (
            IpcCommand::SwitchNetwork {
                nid: u128::MAX,
                enable: false,
            },
            r#"{"SwitchNetwork":{"nid":340282366920938463463374607431768211455,"enable":false}}"#,
            0x041a,
        ),
        (
            IpcCommand::BlockUser {
                rid: 5,
                block: true,
            },
            r#"{"BlockUser":{"rid":5,"block":true}}"#,
            0x041b,
        ),
        (
            IpcCommand::EditChatMessage {
                chat: 8,
                message: 9,
                text: "hi".into(),
            },
            r#"{"EditChatMessage":{"chat":8,"message":9,"text":"hi"}}"#,
            0x041c,
        ),
        (
            IpcCommand::DeleteChatMessage {
                chat: 8,
                message: 9,
            },
            r#"{"DeleteChatMessage":{"chat":8,"message":9}}"#,
            0x041d,
        ),
        (
            IpcCommand::ReportChatMessage {
                chat: 8,
                message: 9,
                reason: ReportReason::ChildAbuse,
                text: String::new(),
            },
            r#"{"ReportChatMessage":{"chat":8,"message":9,"reason":"child_abuse","text":""}}"#,
            0x041e,
        ),
        (
            IpcCommand::SetFirewall {
                rules: FirewallRules {
                    mode: FirewallMode::Custom,
                    ports: vec![PortRule {
                        protocol: PortProtocol::Udp,
                        first: 27015,
                        last: 27030,
                    }],
                },
            },
            r#"{"SetFirewall":{"rules":{"mode":"custom","ports":[{"protocol":"udp","first":27015,"last":27030}]}}}"#,
            0x041f,
        ),
        (
            IpcCommand::OpenPrivateChat { rid: 5 },
            r#"{"OpenPrivateChat":{"rid":5}}"#,
            0x0415,
        ),
        (
            IpcCommand::PeerDetail { rid: 5 },
            r#"{"PeerDetail":{"rid":5}}"#,
            0x0408,
        ),
        (
            IpcCommand::InitiatePeerHandshake { rid: 5 },
            r#"{"InitiatePeerHandshake":{"rid":5}}"#,
            0x0401,
        ),
        (
            IpcCommand::ClosePeerLink { rid: 5 },
            r#"{"DesconectarPar":{"rid":5}}"#,
            0x0405,
        ),
        (
            IpcCommand::ConnectPeerViaBroker { rid: 5 },
            r#"{"ConectarParViaBroker":{"rid":5}}"#,
            0x0409,
        ),
        (IpcCommand::DataPlaneStatus, r#""EstadoPlano""#, 0x0406),
        (
            IpcCommand::SetPeerTransport {
                rid: 5,
                mode: TransportMode::Enet,
            },
            r#"{"SetPeerTransport":{"rid":5,"mode":"enet"}}"#,
            0x0411,
        ),
    ];
    for (cmd, json, id) in cases {
        assert_eq!(command_json(&cmd), json);
        assert_eq!(cmd.command_id(), id, "{json}");
        let back: IpcCommand = serde_json::from_str(json).unwrap();
        assert_eq!(back, cmd);
    }
}

#[test]
fn command_labels_are_pinned() {
    assert_eq!(
        IpcCommand::ClosePeerLink { rid: 1 }.name(),
        "DesconectarPar"
    );
    assert_eq!(
        IpcCommand::ConnectPeerViaBroker { rid: 1 }.name(),
        "ConectarParViaBroker"
    );
    assert_eq!(IpcCommand::DataPlaneStatus.name(), "EstadoPlano");
    assert_eq!(
        IpcCommand::LeaveNetworkByNid { nid: String::new() }.name(),
        "LeaveNetwork"
    );
}

fn round_trip(json: &str) -> IpcResponse {
    let decoded = decode_response(json.as_bytes()).unwrap();
    let expected: Value = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_value(&decoded).unwrap(), expected);
    decoded
}

const PRESENCE_SNAPSHOT: &str = r#"{"PresenceSnapshot":{"control_session":"SessionActive","active_network":"bench","active_network_id":11,"network_ids":{"bench":11},"memberships":[{"name":"bench","nid":"0b","id":11,"peers":[7],"role":"admin","ask_to_join":true,"closed":false,"public":false,"muted":false,"off":false,"members":[{"rid":6,"name":"new","role":"pending","muted":false,"off":false}]}],"powered":true,"peers":[{"rid":7,"name":"peer-7","vip":"26.1.2.3","listed":true,"presence":"online","channel":"authenticated","route":"ENET","traffic":{"rx_bytes":10,"tx_bytes":20},"last_error":null,"rtt_us":31000,"connected_ms":5000,"policy":{"mode":"enet","paused":false,"dialing":false,"failures":0,"retry_in_ms":null,"measurements":[{"transport":"ENET","rtt_us":30000,"early_losses":0}]},"blocked":true}],"virtual_ip":"26.0.0.1","virtual_mac":[2,26,1,2,3,4],"networks":["bench"],"plano":{"quadros_lidos":1,"quadros_escritos":2,"quadros_despachados":3,"quadros_invalidos":4},"own_rid":99,"own_name":"me","broker_rtt_us":1500,"vpn":{"enabled":true,"control":"online","error":null},"chats":[{"id":8,"name":"bench","nid":"0b","rid":null,"unread":true,"revision":2}],"firewall":{"mode":"protected","ports":[],"decided":true,"system":"ufw","system_allows":false}}}"#;

#[test]
fn presence_snapshot_keys_are_pinned() {
    let IpcResponse::PresenceSnapshot {
        data_plane,
        peers,
        memberships,
        own_rid,
        ..
    } = round_trip(PRESENCE_SNAPSHOT)
    else {
        panic!("unexpected variant");
    };
    let data_plane = data_plane.unwrap();
    assert_eq!(
        (
            data_plane.frames_read,
            data_plane.frames_written,
            data_plane.frames_dispatched,
            data_plane.frames_invalid
        ),
        (1, 2, 3, 4)
    );
    assert_eq!(peers[0].traffic.unwrap().tx_bytes, 20);
    assert_eq!(memberships[0].peers, vec![7]);
    assert_eq!(own_rid, Some(99));
}

#[test]
fn a_daemon_that_does_not_send_the_transport_fields_is_understood() {
    let start = PRESENCE_SNAPSHOT.find(r#","rtt_us":31000"#).unwrap();
    let end = PRESENCE_SNAPSHOT.find(r#"}],"virtual_ip""#).unwrap();
    let older = format!(
        "{}{}",
        &PRESENCE_SNAPSHOT[..start],
        &PRESENCE_SNAPSHOT[end..]
    );
    let older = older.replace(
        r#","vpn":{"enabled":true,"control":"online","error":null}"#,
        "",
    );
    let cut = |text: String, from: &str, to: &str| {
        let start = text.find(from).unwrap();
        let end = start + text[start..].find(to).unwrap();
        format!("{}{}", &text[..start], &text[end..])
    };
    let older = cut(older, r#","role":"admin""#, r#"}],"powered""#);
    let older = cut(older, r#","firewall""#, "}}");
    let older = older.replacen("}}}", "}}", 1);
    for new in ["policy", "vpn", "role", "firewall", "blocked"] {
        assert!(!older.contains(new), "{new}");
    }
    let IpcResponse::PresenceSnapshot {
        peers,
        vpn,
        memberships,
        firewall,
        ..
    } = decode_response(older.as_bytes()).unwrap()
    else {
        panic!("unexpected variant");
    };
    assert_eq!(memberships[0].standing.role, MemberRole::Unknown);
    assert!(memberships[0].standing.members.is_empty() && !peers[0].blocked);
    assert_eq!(firewall, None);
    assert_eq!(peers[0].policy.mode, TransportMode::Automatic);
    assert_eq!((peers[0].rtt_us, vpn), (None, None));
}

#[test]
fn plane_counters_keep_the_legacy_alias() {
    let json = PRESENCE_SNAPSHOT.replace("quadros_invalidos", "arquivos_invalidos");
    let IpcResponse::PresenceSnapshot { data_plane, .. } =
        decode_response(json.as_bytes()).unwrap()
    else {
        panic!("unexpected variant");
    };
    assert_eq!(data_plane.unwrap().frames_invalid, 4);
}

#[test]
fn simple_responses_round_trip() {
    round_trip(r#"{"Success":{"message":"ok"}}"#);
    round_trip(r#"{"Error":{"code":503,"message":"x"}}"#);
    round_trip(
        r#"{"Status":{"connected":true,"virtual_ip":"26.0.0.1","active_network":"a","peers_online":2}}"#,
    );
    round_trip(r#"{"NodeInfo":{"node_id":1,"virtual_ip":null,"online":false}}"#);
    round_trip(
        r#"{"NodeAddress":{"virtual_ip":"26.0.0.1","virtual_mac":[1,2,3,4,5,6],"plane_operational":true}}"#,
    );
    round_trip(r#"{"NetworkList":{"networks":["a"]}}"#);
    round_trip(
        r#"{"ChatMessages":{"chat":8,"more":true,"revision":2,"messages":[{"id":9,"sent_ms":1640995200000,"author":5,"own":false,"name":"peer","kind":"text","text":"hi","reply_to":8,"edited":true,"deleted":false,"blocked":true}]}}"#,
    );
    round_trip(r#"{"NetworkActionResult":{"success":true,"message":"m","network_id":5}}"#);
    round_trip(
        r#"{"NetworkSearchResults":{"networks":[{"name":"a","member_count":3}],"next_cursor":4}}"#,
    );
    round_trip(r#"{"PeerList":{"peers":[1,2]}}"#);
    round_trip(r#"{"PeerSessionStatus":{"rid":1,"state":"Established","transport":"Tcp"}}"#);
    round_trip(r#"{"EstadoPlano":{"plano":{"x":1}}}"#);
}

#[test]
fn peer_detail_keeps_the_data_plane_view_raw() {
    let json = r#"{"PeerDetail":{"rid":7,"session_state":"Established","transport_type":"Tcp","data_plane":{"rid":7,"rid_proprio":9,"vip":"26.1.2.3","rota":"TCP","mac_peer":"02:1a:00:00:00:01","versao":1,"rx_bytes":5,"tx_bytes":6,"descartados":0,"fila_ocupacao":0,"fila_pico_observado":1,"fila_cheia":false,"fila_fechada":false,"morto":false},"plane_operational":true}}"#;
    let IpcResponse::PeerDetail { data_plane, .. } = round_trip(json) else {
        panic!("unexpected variant");
    };
    assert_eq!(data_plane["rota"], "TCP");
    assert_eq!(data_plane["fila_pico_observado"], 1);
}

#[test]
fn known_ipc_mismatches_keep_their_current_behaviour() {
    let daemon_status =
        r#"{"PeerSessionStatus":{"rid":1,"state":"Established","transport_type":"Tcp"}}"#;
    let IpcResponse::PeerSessionStatus { transport, .. } =
        decode_response(daemon_status.as_bytes()).unwrap()
    else {
        panic!("unexpected variant");
    };
    assert_eq!(transport, None);

    let daemon_plane = r#"{"PlanoEstado":{"rid_proprio":1,"pares":[],"quadros_lidos":0,"quadros_escritos":0,"quadros_despachados":0,"arquivos_invalidos":0,"descartados_par":0,"descartados_tap":0,"tap":true}}"#;
    assert!(decode_response(daemon_plane.as_bytes()).is_err());

    let daemon_attempts = r#"{"ConexoesEstado":{"conexoes":[{"rid":1,"estado":"pending","transporte":null,"falha":null,"segundos":0}]}}"#;
    assert!(decode_response(daemon_attempts.as_bytes()).is_err());
}

const SETTINGS_FIXTURE: &str = r#"{
  "modo": "compacto",
  "modo_inicial": "completo",
  "tema": "forest",
  "esquema": "escuro",
  "idioma": "en",
  "lembrar_tamanho": false,
  "tamanho_completo": { "largura": 1200.0, "altura": 800.0 },
  "tamanho_compacto": { "largura": 400.0, "altura": 640.0 },
  "minimizar_para_bandeja": true,
  "fechar_para_bandeja": true,
  "notificacoes": true,
  "diagnostico_avancado": true,
  "mostrar_offline": false,
  "medir_latencia": false,
  "reduzir_transparencia": true,
  "reduzir_movimento": true,
  "intervalo_s": 5,
  "socket": "/tmp/custom.sock"
}"#;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("rustmin-gui-golden-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn settings_fixture_loads_every_field_and_saves_the_same_keys() {
    let dir = temp_dir("settings");
    let path = dir.join("settings.json");
    std::fs::write(&path, SETTINGS_FIXTURE).unwrap();
    let prefs = preferences::load(&path);
    let expected = Preferences {
        mode: WindowMode::Compact,
        startup_mode: StartupMode::Full,
        theme: "forest".into(),
        scheme: Scheme::Dark,
        language: Language::En,
        remember_size: false,
        full_size: Some(WindowSize {
            width: 1200.0,
            height: 800.0,
        }),
        compact_size: Some(WindowSize {
            width: 400.0,
            height: 640.0,
        }),
        minimize_to_tray: true,
        close_to_tray: true,
        notifications: true,
        advanced_diagnostics: true,
        show_offline: false,
        measure_latency: false,
        reduce_transparency: true,
        reduce_motion: true,
        interval_s: 5,
        socket: Some("/tmp/custom.sock".into()),
    };
    assert_eq!(prefs, expected);

    let saved = dir.join("out").join("settings.json");
    preferences::save(&saved, &prefs).unwrap();
    let written: Value = serde_json::from_slice(&std::fs::read(&saved).unwrap()).unwrap();
    let fixture: Value = serde_json::from_str(SETTINGS_FIXTURE).unwrap();
    assert_eq!(written, fixture);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn settings_enum_values_are_pinned() {
    let as_json = |v: Value| v.as_str().unwrap().to_string();
    assert_eq!(
        as_json(serde_json::to_value(WindowMode::Full).unwrap()),
        "completo"
    );
    assert_eq!(
        as_json(serde_json::to_value(WindowMode::Compact).unwrap()),
        "compacto"
    );
    assert_eq!(
        as_json(serde_json::to_value(StartupMode::Full).unwrap()),
        "completo"
    );
    assert_eq!(
        as_json(serde_json::to_value(StartupMode::Compact).unwrap()),
        "compacto"
    );
    assert_eq!(
        as_json(serde_json::to_value(StartupMode::Last).unwrap()),
        "ultimo"
    );
    assert_eq!(
        as_json(serde_json::to_value(Scheme::System).unwrap()),
        "sistema"
    );
    assert_eq!(
        as_json(serde_json::to_value(Scheme::Dark).unwrap()),
        "escuro"
    );
    assert_eq!(
        as_json(serde_json::to_value(Scheme::Light).unwrap()),
        "claro"
    );
    assert_eq!(
        as_json(serde_json::to_value(Language::PtBr).unwrap()),
        "pt_br"
    );
    assert_eq!(as_json(serde_json::to_value(Language::En).unwrap()), "en");
}

#[test]
fn default_settings_serialize_to_the_pinned_keys() {
    let value = serde_json::to_value(Preferences::default()).unwrap();
    let expected: Value = serde_json::from_str(
        r#"{"modo":"completo","modo_inicial":"ultimo","tema":"violet","esquema":"sistema","idioma":"en","lembrar_tamanho":true,"tamanho_completo":null,"tamanho_compacto":null,"minimizar_para_bandeja":false,"fechar_para_bandeja":false,"notificacoes":false,"diagnostico_avancado":false,"mostrar_offline":true,"medir_latencia":true,"reduzir_transparencia":false,"reduzir_movimento":false,"intervalo_s":1,"socket":null}"#,
    )
    .unwrap();
    assert_eq!(value, expected);
}
