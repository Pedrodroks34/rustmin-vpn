use rustmin_gui::backend::client::{send_once_trusting, ClientError};
use rustmin_gui::backend::config::{resolve, resolve_in, SocketEnvironment, SocketSource};
use rustmin_gui::backend::format::display_name;
use rustmin_gui::backend::poller::{availability_after, poll_once, PollConfig};
use rustmin_gui::backend::trust::{accepts, is_trusted_daemon_uid, system_user_uid};
use rustmin_gui::backend::types::DaemonAvailability;
use rustmin_gui::backend::wire::{self, IpcCommand};
use rustmin_gui::preferences::Language;
use rustmin_gui::session::SessionState;
use rustmin_gui::single_instance::{acquire_in, pending_requests, Instance};
use rustmin_gui::{labels, notifications, single_instance};
use serde_json::json;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{SocketAddr, UnixListener as StdListener, UnixStream as StdStream};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

const PASSWORD: &str = "password-that-must-not-leak";

fn socket_path(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "rustmin-gui-sec-{label}-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    path
}

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

async fn bytes_received_by_fake_daemon(listener: UnixListener) -> Vec<u8> {
    let (mut client, _) = listener.accept().await.unwrap();
    let mut received = vec![0; wire::HANDSHAKE_SIZE];
    let count = client.read(&mut received).await.unwrap_or(0);
    received.truncate(count);
    if count == wire::HANDSHAKE_SIZE {
        client.write_all(&received).await.unwrap();
        let mut rest = vec![0; 4096];
        let count = client.read(&mut rest).await.unwrap_or(0);
        received.extend_from_slice(&rest[..count]);
    }
    received
}

#[tokio::test]
async fn untrusted_server_receives_no_byte_and_no_password() {
    let path = socket_path("fake");
    let listener = UnixListener::bind(&path).unwrap();
    let fake_daemon = tokio::spawn(bytes_received_by_fake_daemon(listener));
    let command = IpcCommand::JoinNetwork {
        network_name: "network".into(),
        password: PASSWORD.into(),
    };
    let uid = current_uid();
    let result = send_once_trusting(&path, &command, |server| server != uid).await;
    let received = fake_daemon.await.unwrap();
    std::fs::remove_file(&path).unwrap();

    assert!(
        !String::from_utf8_lossy(&received).contains(PASSWORD),
        "the password reached the false daemon"
    );
    assert!(
        received.is_empty(),
        "{} bytes reached the false daemon",
        received.len()
    );
    assert_eq!(
        result.unwrap_err(),
        ClientError::UntrustedServer {
            path,
            uid: Some(uid)
        }
    );
}

#[test]
fn default_socket_is_never_under_the_shared_temp_directory() {
    std::env::remove_var("RUSTMIN_SOCKET");
    let path = resolve(None).path;
    assert!(!path.starts_with("/tmp"), "got {}", path.display());
}

#[test]
fn full_backlog_on_the_abstract_name_does_not_block_startup() {
    let name = format!("rustmin-gui-test-full-{}", std::process::id());
    let address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let squatter = StdListener::bind_addr(&address).unwrap();
    assert_eq!(unsafe { libc::listen(squatter.as_raw_fd(), 0) }, 0);
    let _pending = StdStream::connect_addr(&address).unwrap();

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(single_instance::acquire(&name).is_err());
    });
    let refused = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the start is stuck in connect");
    assert!(refused, "a name of another program is not an instance");
}

#[test]
fn request_from_another_user_is_dropped_before_reading() {
    let (mut sender, receiver) = StdStream::pair().unwrap();
    sender.write_all(single_instance::SHOW_REQUEST).unwrap();
    let mut observer = receiver.try_clone().unwrap();
    let another_uid = unsafe { libc::getuid() }.wrapping_add(1);
    assert!(!single_instance::valid_request_from(receiver, another_uid));

    observer.set_nonblocking(true).unwrap();
    let mut unread = [0u8; 16];
    let count = observer
        .read(&mut unread)
        .expect("data of another user were read before the uid");
    assert_eq!(&unread[..count], single_instance::SHOW_REQUEST);
}

#[test]
fn notification_body_has_no_markup_and_ends_the_options() {
    let arguments = notifications::arguments("Conectado a <a href=\"http://x\">y</a> & <b>z</b>");
    let body = arguments.last().unwrap();
    assert!(!body.contains('<') && !body.contains('>'), "got {body}");
    assert_eq!(
        body,
        "Conectado a &lt;a href=\"http://x\"&gt;y&lt;/a&gt; &amp; &lt;b&gt;z&lt;/b&gt;"
    );
    let end_of_options = arguments.iter().position(|a| a == "--");
    assert_eq!(end_of_options, Some(arguments.len() - 3));
}

#[tokio::test]
async fn remote_peer_name_is_sanitized_when_the_snapshot_arrives() {
    let path = socket_path("names");
    let listener = UnixListener::bind(&path).unwrap();
    let hostile = format!("\u{202e}pc\u{2066}\u{7}\n{}", "a".repeat(200));
    let response = json!({ "PresenceSnapshot": {
        "control_session": "SessionActive", "active_network": "<b>\u{202e}rede",
        "powered": true, "virtual_ip": null, "virtual_mac": null,
        "networks": ["<b>\u{202e}rede"], "plano": null,
        "peers": [
            { "rid": 7, "name": hostile, "listed": true, "presence": "online",
              "channel": "absent", "route": null, "last_error": null },
            { "rid": 8, "name": "Ana <3 & João", "listed": true, "presence": "online",
              "channel": "absent", "route": null, "last_error": null },
        ],
    } });
    let daemon = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut greeting = [0; wire::HANDSHAKE_SIZE];
        client.read_exact(&mut greeting).await.unwrap();
        client.write_all(&greeting).await.unwrap();
        client.read_u16_le().await.unwrap();
        let mut request = vec![0; client.read_u32_le().await.unwrap() as usize];
        client.read_exact(&mut request).await.unwrap();
        let body = serde_json::to_vec(&response).unwrap();
        client.write_u32_le(body.len() as u32).await.unwrap();
        client.write_all(&body).await.unwrap();
    });
    let config = PollConfig {
        path: path.display().to_string(),
        use_mock: false,
        interval: Duration::ZERO,
    };
    let snapshot = poll_once(&config, &mut VecDeque::new()).await;
    daemon.await.unwrap();
    std::fs::remove_file(&path).unwrap();

    let name = snapshot.peers[0].name.as_deref().unwrap();
    assert!(name.starts_with("pcaaa"), "got {name:?}");
    assert_eq!(name.chars().count(), 64);
    assert_eq!(snapshot.peers[1].name.as_deref(), Some("Ana <3 & João"));
    assert_eq!(snapshot.networks[0].name, "<b>rede");
}

struct PrivateDirectory(PathBuf);

impl PrivateDirectory {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("rustmin-gui-sec-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn touch(path: &Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, b"").unwrap();
}

#[test]
fn runtime_directory_is_used_only_by_uninstalled_builds() {
    let directory = PrivateDirectory::new("resolucao");
    let system_socket = directory.path().join("run/daemon.sock");
    let runtime_dir = directory.path().join("user");
    let user_socket = runtime_dir.join("rustmin-vpn/daemon.sock");
    let mut environment = SocketEnvironment {
        override_path: None,
        system_socket: system_socket.clone(),
        runtime_dir: Some(runtime_dir),
        installed: false,
    };

    let absent = resolve_in(None, &environment);
    assert_eq!(
        (absent.path, absent.source),
        (system_socket.clone(), SocketSource::Default)
    );

    touch(&user_socket);
    let development = resolve_in(None, &environment);
    assert_eq!(
        (development.path, development.source),
        (user_socket, SocketSource::UserExisting)
    );

    environment.installed = true;
    let installed = resolve_in(None, &environment);
    assert_eq!(
        (installed.path, installed.source),
        (system_socket.clone(), SocketSource::Default)
    );

    environment.installed = false;
    touch(&system_socket);
    let running = resolve_in(None, &environment);
    assert_eq!(
        (running.path, running.source),
        (system_socket, SocketSource::SystemExisting)
    );

    environment.override_path = Some("/override.sock".into());
    assert_eq!(
        resolve_in(None, &environment).path,
        Path::new("/override.sock")
    );
    assert_eq!(
        resolve_in(Some("/preferencia.sock"), &environment).path,
        Path::new("/preferencia.sock")
    );
}

#[test]
fn only_root_the_own_user_and_the_service_user_are_trusted() {
    assert!(accepts(0, 1000, || None));
    assert!(accepts(1000, 1000, || None));
    assert!(accepts(970, 1000, || Some(970)));
    assert!(!accepts(970, 1000, || None));
    assert!(!accepts(1001, 1000, || Some(970)));
    assert!(is_trusted_daemon_uid(0));
    assert!(is_trusted_daemon_uid(current_uid()));
    assert_eq!(system_user_uid(c"root"), Some(0));
    assert_eq!(system_user_uid(c"radmin-user-does-not-exist"), None);
}

#[test]
fn untrusted_server_has_its_own_state_and_text_in_both_languages() {
    let untrusted = ClientError::UntrustedServer {
        path: PathBuf::from("/x.sock"),
        uid: Some(1001),
    };
    assert_eq!(
        availability_after(&untrusted),
        DaemonAvailability::UntrustedServer
    );
    assert_eq!(
        availability_after(&ClientError::Timeout),
        DaemonAvailability::Unavailable,
        "a service that does not answer is not a stopped service"
    );
    let en = labels::untrusted_daemon(Language::En);
    let pt = labels::untrusted_daemon(Language::PtBr);
    assert_ne!(en, pt);
    for (language, text) in [(Language::En, en), (Language::PtBr, pt)] {
        let problem = SessionState::ServiceUntrusted.problem(language).unwrap();
        assert_eq!(problem.body, text);
        assert!(problem.command.is_empty(), "no command can help here");
    }
}

#[test]
fn second_launch_signals_the_first_and_a_crash_leaves_no_block() {
    let directory = PrivateDirectory::new("instancia");
    let Ok(Instance::Primary(first)) = acquire_in(directory.path()) else {
        panic!("the first instance did not take over")
    };
    assert!(matches!(
        acquire_in(directory.path()),
        Ok(Instance::AlreadyRunning)
    ));
    assert_eq!(pending_requests(&first), 1);

    drop(first);
    assert!(directory.path().join(single_instance::SOCKET_FILE).exists());
    let Ok(Instance::Primary(_after_crash)) = acquire_in(directory.path()) else {
        panic!("an old socket stopped the new instance")
    };
}

#[test]
fn simultaneous_launches_produce_exactly_one_primary() {
    let directory = PrivateDirectory::new("corrida");
    let barrier = std::sync::Barrier::new(8);
    let instances: Vec<Instance> = std::thread::scope(|scope| {
        let launches: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    acquire_in(directory.path()).unwrap()
                })
            })
            .collect();
        launches.into_iter().map(|l| l.join().unwrap()).collect()
    });
    let primaries: Vec<_> = instances
        .iter()
        .filter_map(|instance| match instance {
            Instance::Primary(listener) => Some(listener),
            Instance::AlreadyRunning => None,
        })
        .collect();
    assert_eq!(primaries.len(), 1);
    assert_eq!(pending_requests(primaries[0]), 7);
}

#[test]
fn shared_directory_is_not_accepted_as_runtime_directory() {
    let directory = PrivateDirectory::new("permission");
    assert!(single_instance::is_private_directory(directory.path()));
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!single_instance::is_private_directory(directory.path()));
    assert!(!single_instance::is_private_directory(Path::new(
        "relative"
    )));
}

#[test]
fn display_name_keeps_ordinary_names_and_counts_characters() {
    assert_eq!(display_name("José 💻 PC-01"), "José 💻 PC-01");
    assert_eq!(display_name(&"é".repeat(64)), "é".repeat(64));
    let long = display_name(&"é".repeat(65));
    assert_eq!(long.chars().count(), 64);
    assert!(long.ends_with('…'));
    assert_eq!(display_name("\u{202e}\u{2069}\u{200f}"), "");
}

#[test]
fn notification_body_escapes_are_not_decoded_into_markup() {
    let arguments = notifications::arguments(r"\074b\076x\n");
    assert_eq!(arguments.last().unwrap(), r"\\074b\\076x\\n");
}
