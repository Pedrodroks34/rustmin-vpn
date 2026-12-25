use std::path::PathBuf;

pub const SYSTEM_SOCKET_PATH: &str = "/run/rustmin-vpn/daemon.sock";
const USER_SOCKET_IN_RUNTIME_DIR: &str = "rustmin-vpn/daemon.sock";

#[derive(Debug, Clone)]
pub struct SocketResolution {
    pub path: PathBuf,
    pub source: SocketSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketSource {
    Explicit,
    SystemExisting,
    UserExisting,
    Default,
}

#[derive(Debug, Clone)]
pub struct SocketEnvironment {
    pub override_path: Option<PathBuf>,
    pub system_socket: PathBuf,
    pub runtime_dir: Option<PathBuf>,
    pub installed: bool,
}

impl SocketEnvironment {
    pub fn current() -> Self {
        Self {
            override_path: std::env::var("RUSTMIN_SOCKET")
                .ok()
                .filter(|path| !path.is_empty())
                .map(PathBuf::from),
            system_socket: PathBuf::from(SYSTEM_SOCKET_PATH),
            runtime_dir: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
            installed: std::env::current_exe().map_or(true, |exe| exe.starts_with("/usr")),
        }
    }

    fn user_socket(&self) -> Option<PathBuf> {
        if self.installed {
            return None;
        }
        self.runtime_dir
            .as_ref()
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(USER_SOCKET_IN_RUNTIME_DIR))
            .filter(|socket| socket.exists())
    }
}

pub fn resolve(explicit: Option<&str>) -> SocketResolution {
    resolve_in(explicit, &SocketEnvironment::current())
}

pub fn resolve_in(explicit: Option<&str>, environment: &SocketEnvironment) -> SocketResolution {
    let chosen = explicit
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .or_else(|| environment.override_path.clone());
    if let Some(path) = chosen {
        return SocketResolution {
            path,
            source: SocketSource::Explicit,
        };
    }
    let system = environment.system_socket.clone();
    if system.exists() {
        return SocketResolution {
            path: system,
            source: SocketSource::SystemExisting,
        };
    }
    match environment.user_socket() {
        Some(path) => SocketResolution {
            path,
            source: SocketSource::UserExisting,
        },
        None => SocketResolution {
            path: system,
            source: SocketSource::Default,
        },
    }
}
