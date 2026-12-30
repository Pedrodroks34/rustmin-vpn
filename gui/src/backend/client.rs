use super::trust::is_trusted_daemon_uid;
use super::wire::{self, IpcCommand, IpcResponse};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(6);
/// The service answers from memory. The window calls it silent after two of these in a row.
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(4);
/// Closing links, joining tasks and closing the interface have limits of their own in the daemon.
const CLOSING_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
/// The daemon waits for the server, and before that for a login or another network command.
const NETWORK_COMMAND_TIMEOUT: Duration = Duration::from_secs(75);
/// The first power-on of a new device registers it on the server.
const POWER_ON_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    Unavailable {
        path: PathBuf,
        reason: String,
    },
    /// The socket does not open for this session.
    NoPermission,
    /// The service closed the connection before the greeting.
    Refused,
    /// The connection ended while an answer was expected.
    Lost {
        reason: String,
    },
    Handshake {
        reason: String,
    },
    Wire {
        reason: String,
    },
    Timeout,
    Daemon {
        code: u32,
        message: String,
    },
    UntrustedServer {
        path: PathBuf,
        uid: Option<u32>,
    },
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable { path, reason } => {
                write!(
                    f,
                    "the service is not available at {}: {}",
                    path.display(),
                    reason
                )
            }
            Self::NoPermission => write!(f, "this user has no permission to use the service"),
            Self::Refused => write!(f, "the service refused the connection of this user"),
            Self::Lost { reason } => {
                write!(
                    f,
                    "the service ended the connection before the answer: {reason}"
                )
            }
            Self::Handshake { reason } => write!(f, "handshake refused: {reason}"),
            Self::Wire { reason } => write!(f, "protocol: {reason}"),
            Self::Timeout => write!(f, "the service did not answer in time"),
            Self::Daemon { code, message } => write!(f, "daemon[{code}]: {message}"),
            Self::UntrustedServer { path, uid } => write!(
                f,
                "the process that answers at {} is not the Rustmin VPN service (uid {})",
                path.display(),
                uid.map_or_else(|| "?".to_string(), |uid| uid.to_string())
            ),
        }
    }
}

impl std::error::Error for ClientError {}

pub struct Client {
    stream: UnixStream,
}

impl Client {
    pub async fn connect(path: &Path) -> std::result::Result<Self, ClientError> {
        Self::connect_trusting(path, is_trusted_daemon_uid).await
    }

    pub async fn connect_trusting(
        path: &Path,
        is_trusted: impl FnOnce(u32) -> bool,
    ) -> std::result::Result<Self, ClientError> {
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(path))
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|e| match e.kind() {
                ErrorKind::PermissionDenied => ClientError::NoPermission,
                _ => ClientError::Unavailable {
                    path: path.to_path_buf(),
                    reason: e.to_string(),
                },
            })?;

        // Nothing may be written before this check: the next bytes can carry a network password.
        let uid = stream.peer_cred().ok().map(|peer| peer.uid());
        if !uid.is_some_and(is_trusted) {
            return Err(ClientError::UntrustedServer {
                path: path.to_path_buf(),
                uid,
            });
        }

        let mut client = Self { stream };
        tokio::time::timeout(CONNECT_TIMEOUT, client.send_handshake())
            .await
            .map_err(|_| ClientError::Timeout)??;
        Ok(client)
    }

    async fn send_handshake(&mut self) -> std::result::Result<(), ClientError> {
        let pid = std::process::id();
        let greeting = wire::handshake_bytes(pid);
        self.stream
            .write_all(&greeting)
            .await
            .map_err(greeting_error)?;
        self.stream.flush().await.map_err(greeting_error)?;

        let mut response = [0u8; wire::HANDSHAKE_SIZE];
        self.stream
            .read_exact(&mut response)
            .await
            .map_err(greeting_error)?;
        wire::parse_handshake(&response).map_err(|reason| ClientError::Handshake { reason })
    }

    pub async fn command(
        &mut self,
        cmd: &IpcCommand,
    ) -> std::result::Result<IpcResponse, ClientError> {
        let body = wire::encode_request(cmd).map_err(|reason| ClientError::Wire { reason })?;
        self.stream.write_all(&body).await.map_err(lost)?;
        self.stream.flush().await.map_err(lost)?;

        let mut header = [0u8; 4];
        self.stream.read_exact(&mut header).await.map_err(lost)?;
        let size = u32::from_le_bytes(header) as usize;
        if size > wire::MAX_RESPONSE {
            return Err(ClientError::Wire {
                reason: format!("an answer of {size} bytes is over the limit"),
            });
        }
        let mut body = vec![0u8; size];
        self.stream.read_exact(&mut body).await.map_err(lost)?;

        let response =
            wire::decode_response(&body).map_err(|reason| ClientError::Wire { reason })?;
        match response {
            IpcResponse::Error { code, message } => Err(ClientError::Daemon { code, message }),
            other => Ok(other),
        }
    }

    pub async fn command_with_deadline(
        &mut self,
        cmd: &IpcCommand,
    ) -> std::result::Result<IpcResponse, ClientError> {
        tokio::time::timeout(command_deadline(cmd), self.command(cmd))
            .await
            .map_err(|_| ClientError::Timeout)?
    }
}

/// The peer was already checked, so an early close is a decision of the service.
fn greeting_error(error: std::io::Error) -> ClientError {
    match error.kind() {
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe => {
            ClientError::Refused
        }
        _ => ClientError::Handshake {
            reason: error.to_string(),
        },
    }
}

fn lost(error: std::io::Error) -> ClientError {
    ClientError::Lost {
        reason: error.to_string(),
    }
}

pub fn command_deadline(cmd: &IpcCommand) -> Duration {
    match cmd {
        IpcCommand::JoinNetwork { .. }
        | IpcCommand::CreateNetwork { .. }
        | IpcCommand::LeaveNetwork { .. }
        | IpcCommand::LeaveNetworkByNid { .. }
        | IpcCommand::DeleteNetworkByNid { .. }
        | IpcCommand::RenameDevice { .. } => NETWORK_COMMAND_TIMEOUT,
        IpcCommand::ConnectPeerViaBroker { .. }
        | IpcCommand::ReadChat { .. }
        | IpcCommand::SendChatMessage { .. }
        | IpcCommand::OpenPrivateChat { .. } => CONNECT_COMMAND_TIMEOUT,
        IpcCommand::SwitchPower { enable: true } => POWER_ON_TIMEOUT,
        IpcCommand::SwitchPower { enable: false }
        | IpcCommand::ClosePeerLink { .. }
        | IpcCommand::SetPeerTransport { .. } => CLOSING_TIMEOUT,
        IpcCommand::PresenceSnapshot => SNAPSHOT_TIMEOUT,
        _ => COMMAND_TIMEOUT,
    }
}

pub async fn send_once(
    path: &Path,
    cmd: &IpcCommand,
) -> std::result::Result<IpcResponse, ClientError> {
    let mut client = Client::connect(path).await?;
    client.command_with_deadline(cmd).await
}

pub async fn send_once_trusting(
    path: &Path,
    cmd: &IpcCommand,
    is_trusted: impl FnOnce(u32) -> bool,
) -> std::result::Result<IpcResponse, ClientError> {
    let mut client = Client::connect_trusting(path, is_trusted).await?;
    client.command_with_deadline(cmd).await
}
