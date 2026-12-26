//! The name of this device: the server decides, and the file and the window follow.

use super::*;
use crate::client::control_flow::{load_identity, save_identity};
use crate::daemon::power::TestDir;
use std::os::unix::fs::PermissionsExt;

/// The daemon with an identity in a file, as on a computer.
async fn service(b: &Broker, dir: &TestDir) -> (Daemon, Arc<DaemonContext>) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    if load_identity(dir.path()).is_err() {
        let identity = DeviceIdentity {
            rid: OWN_RID,
            vip: OWN_VIP,
            server: b.address,
            name: "old name".to_string(),
            companion: [1u8; 16],
            credential: CREDENTIAL.to_vec(),
            legacy_credential: Some(vec![7u8; 8]),
        };
        save_identity(dir.path(), &identity).unwrap();
    }
    let mut cfg = crate::config::Config::default();
    cfg.interface.mock_mode = true;
    let socket = std::env::temp_dir().join(format!(
        "rustmin-name-{}-{}.sock",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut daemon = Daemon::with_state_dir(cfg, dir.path().to_path_buf()).with_ipc_socket(socket);
    let ctx = daemon.context();
    *ctx.control_key_modulus.lock().await = Some(b.modulus.clone());
    daemon.start().await.unwrap();
    (daemon, ctx)
}

async fn rename(ctx: &DaemonContext, name: &str) -> IpcResponse {
    ctx.handle(IpcCommand::RenameDevice {
        name: name.to_string(),
    })
    .await
}

fn code(answer: &IpcResponse) -> Option<u32> {
    match answer {
        IpcResponse::Error { code, .. } => Some(*code),
        _ => None,
    }
}

async fn own_name(ctx: &DaemonContext) -> Option<String> {
    match ctx.presence_snapshot().await {
        IpcResponse::PresenceSnapshot { own_name, .. } => own_name,
        other => panic!("{other:?}"),
    }
}

async fn logged_in(ctx: &DaemonContext) {
    wait_until("login", Duration::from_secs(8), async || {
        ctx.control_was_active()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_name_reaches_the_server_the_file_and_the_next_start() {
    let b = default_broker();
    let dir = TestDir::new();
    let (mut daemon, ctx) = service(&b, &dir).await;
    assert!(is_success(&power(&ctx, true).await));
    logged_in(&ctx).await;
    let before = load_identity(dir.path()).unwrap();
    let sessions = b.session();

    let answer = rename(&ctx, "  Sala é ✓ ").await;
    assert!(is_success(&answer), "{answer:?}");
    assert_eq!(b.with_state(|e| e.renames.clone()), ["Sala é ✓"]);
    assert_eq!(b.session(), sessions, "a rename needs no new login");
    assert_eq!(own_name(&ctx).await.as_deref(), Some("Sala é ✓"));
    let after = load_identity(dir.path()).unwrap();
    assert_eq!(after.name, "Sala é ✓");
    assert_eq!(
        (after.rid, after.vip, after.server, after.companion),
        (before.rid, before.vip, before.server, before.companion)
    );
    assert!(after.credential == before.credential);
    assert!(after.legacy_credential == before.legacy_credential);
    let files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_name().to_string_lossy().contains("identity"))
        .collect();
    assert_eq!(files.len(), 1, "{files:?}");
    let mode = files[0].metadata().unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    daemon.stop().await.unwrap();

    let (mut daemon, ctx) = service(&b, &dir).await;
    logged_in(&ctx).await;
    assert_eq!(own_name(&ctx).await.as_deref(), Some("Sala é ✓"));
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_that_the_server_did_not_confirm_changes_nothing_here() {
    let b = default_broker();
    let dir = TestDir::new();
    let (mut daemon, ctx) = service(&b, &dir).await;
    assert!(is_success(&power(&ctx, true).await));
    logged_in(&ctx).await;

    for (mode, expected) in [(RenameMode::Refuse, 409), (RenameMode::Silence, 503)] {
        b.with_state(|e| e.rename = mode);
        let answer = rename(&ctx, "new name").await;
        assert_eq!(code(&answer), Some(expected), "{answer:?}");
        assert_eq!(own_name(&ctx).await.as_deref(), Some("old name"));
        assert_eq!(load_identity(dir.path()).unwrap().name, "old name");
    }
    // The server may have taken the name without an answer. The same request again settles it.
    b.with_state(|e| e.rename = RenameMode::Accept);
    assert!(is_success(&rename(&ctx, "old name").await));
    assert_eq!(b.with_state(|e| e.renames.len()), 3);
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_name_an_unreadable_file_or_a_vpn_that_is_off_sends_nothing() {
    let b = default_broker();
    let dir = TestDir::new();
    let (mut daemon, ctx) = service(&b, &dir).await;
    assert_eq!(code(&rename(&ctx, "new name").await), Some(503));
    assert!(is_success(&power(&ctx, true).await));
    logged_in(&ctx).await;
    let too_long = "é".repeat(65);
    for name in [
        "",
        "   ",
        "a\nrid=1",
        "a\u{0}b",
        "\u{200b} \u{202e}",
        too_long.as_str(),
    ] {
        assert_eq!(code(&rename(&ctx, name).await), Some(400), "{name:?}");
    }
    let file = dir.path().join("identity");
    let kept = std::fs::read(&file).unwrap();
    std::fs::write(&file, "not an identity").unwrap();
    assert_eq!(code(&rename(&ctx, "new name").await), Some(500));
    assert_eq!(std::fs::read(&file).unwrap(), b"not an identity");
    assert!(b.with_state(|e| e.renames.is_empty()));

    std::fs::write(&file, kept).unwrap();
    let longest = "é".repeat(64);
    assert!(is_success(&rename(&ctx, &longest).await));
    assert_eq!(load_identity(dir.path()).unwrap().name, longest);
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_changes_its_name_is_shown_with_the_new_one() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    assert!(is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    wait_member(&ctx, RID_PA, &[NID_A]).await;
    let known = ctx.roster.lock().await.len();
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, 41).unwrap();
    enc.open(TAG_CHANGES).unwrap();
    for (rid, name) in [(RID_PA, "new name"), (999, "a stranger")] {
        enc.open(TlvTag(0x132d)).unwrap();
        enc.int64(TAG_RID, rid).unwrap();
        enc.text(TAG_NODE_NAME, name).unwrap();
        enc.close().unwrap();
    }
    enc.close().unwrap();
    b.push_message(enc.into_inner());
    wait_until("new name", Duration::from_secs(4), async || {
        let IpcResponse::PresenceSnapshot { peers, .. } = ctx.presence_snapshot().await else {
            return false;
        };
        let renamed = peers.iter().find(|p| p.rid == RID_PA);
        renamed.is_some_and(|p| p.name.as_deref() == Some("new name") && p.vip.is_some())
    })
    .await;
    assert_eq!(ctx.roster.lock().await.len(), known, "no member was added");
}
