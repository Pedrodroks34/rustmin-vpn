use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Error, ErrorKind, Read, Result, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const SHOW_REQUEST: &[u8] = b"show\n";
pub const SOCKET_FILE: &str = "rustmin-gui.sock";
const LOCK_FILE: &str = "rustmin-gui.lock";
const HANDOVER_TIMEOUT: Duration = Duration::from_secs(1);
const HANDOVER_INTERVAL: Duration = Duration::from_millis(20);

pub enum Instance {
    Primary(InstanceListener),
    AlreadyRunning,
}

pub struct InstanceListener {
    listener: UnixListener,
    _lock: Option<File>,
}

impl InstanceListener {
    fn new(listener: UnixListener, lock: Option<File>) -> Result<Self> {
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            _lock: lock,
        })
    }
}

pub fn abstract_socket_name() -> String {
    format!("rustmin-gui-{}", current_uid())
}

pub fn acquire_for_session() -> Result<Instance> {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|directory| is_private_directory(directory));
    match runtime_dir {
        Some(directory) => acquire_in(&directory),
        None => acquire(&abstract_socket_name()),
    }
}

pub fn is_private_directory(directory: &Path) -> bool {
    directory.is_absolute()
        && std::fs::metadata(directory).is_ok_and(|metadata| {
            metadata.is_dir() && metadata.uid() == current_uid() && metadata.mode() & 0o077 == 0
        })
}

pub fn acquire_in(directory: &Path) -> Result<Instance> {
    let socket = directory.join(SOCKET_FILE);
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(directory.join(LOCK_FILE))?;
    let deadline = Instant::now() + HANDOVER_TIMEOUT;
    loop {
        match lock.try_lock() {
            // Only the lock holder may unlink the socket: a live instance never loses its own.
            Ok(()) => {
                remove_stale_socket(&socket)?;
                let listener = InstanceListener::new(UnixListener::bind(&socket)?, Some(lock))?;
                return Ok(Instance::Primary(listener));
            }
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(error)) => return Err(error),
        }
        match UnixStream::connect(&socket).and_then(request_show) {
            Ok(()) => return Ok(Instance::AlreadyRunning),
            Err(error) if Instant::now() >= deadline => return Err(error),
            Err(_) => std::thread::sleep(HANDOVER_INTERVAL),
        }
    }
}

pub fn acquire(name: &str) -> Result<Instance> {
    let address = SocketAddr::from_abstract_name(name.as_bytes())?;
    match UnixListener::bind_addr(&address) {
        Ok(listener) => Ok(Instance::Primary(InstanceListener::new(listener, None)?)),
        Err(error) if error.kind() == ErrorKind::AddrInUse => {
            let connection = connect_abstract(name).map_err(|error| match error.kind() {
                ErrorKind::WouldBlock => foreign_owner(),
                _ => error,
            })?;
            request_show(connection)?;
            Ok(Instance::AlreadyRunning)
        }
        Err(error) => Err(error),
    }
}

pub fn valid_request(connection: UnixStream) -> bool {
    valid_request_from(connection, current_uid())
}

pub fn valid_request_from(mut connection: UnixStream, owner: libc::uid_t) -> bool {
    if peer_uid(&connection) != Some(owner) {
        return false;
    }
    let _ = connection.set_read_timeout(Some(Duration::from_millis(200)));
    let mut buffer = [0u8; 16];
    let bytes_read = connection.read(&mut buffer).unwrap_or(0);
    &buffer[..bytes_read] == SHOW_REQUEST
}

pub fn pending_requests(instance: &InstanceListener) -> usize {
    let mut requests = 0;
    while let Ok((connection, _)) = instance.listener.accept() {
        if valid_request(connection) {
            requests += 1;
        }
    }
    requests
}

pub fn serve(instance: InstanceListener, mut on_request: impl FnMut()) {
    if instance.listener.set_nonblocking(false).is_err() {
        return;
    }
    for connection in instance.listener.incoming().flatten() {
        if valid_request(connection) {
            on_request();
        }
    }
}

fn request_show(mut connection: UnixStream) -> Result<()> {
    if peer_uid(&connection) != Some(current_uid()) {
        return Err(foreign_owner());
    }
    connection.set_write_timeout(Some(Duration::from_secs(1)))?;
    connection.write_all(SHOW_REQUEST)
}

fn remove_stale_socket(socket: &Path) -> Result<()> {
    match std::fs::remove_file(socket) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

fn foreign_owner() -> Error {
    Error::new(
        ErrorKind::PermissionDenied,
        "the instance name belongs to another user",
    )
}

// A blocking connect would wait forever on a full backlog that another user controls.
fn connect_abstract(name: &str) -> Result<UnixStream> {
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if name.len() >= address.sun_path.len() {
        return Err(ErrorKind::InvalidInput.into());
    }
    for (slot, byte) in address.sun_path[1..].iter_mut().zip(name.bytes()) {
        *slot = byte as libc::c_char;
    }
    let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + name.len();
    let descriptor = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if descriptor < 0 {
        return Err(Error::last_os_error());
    }
    let connection = unsafe { UnixStream::from_raw_fd(descriptor) };
    let status = unsafe {
        libc::connect(
            connection.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            length as libc::socklen_t,
        )
    };
    if status != 0 {
        return Err(Error::last_os_error());
    }
    connection.set_nonblocking(false)?;
    Ok(connection)
}

fn current_uid() -> libc::uid_t {
    unsafe { libc::getuid() }
}

fn peer_uid(connection: &UnixStream) -> Option<libc::uid_t> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            connection.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut size,
        )
    };
    (result == 0).then_some(credentials.uid)
}
