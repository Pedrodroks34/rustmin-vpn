use crate::presenter::VpnStatus;

pub const NAME: &str = "Rustmin VPN";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VisualState {
    Neutral,
    Disconnected,
    Connecting,
    Connected,
    Failed,
}

impl VisualState {
    pub const ALL: [Self; 5] = [
        Self::Neutral,
        Self::Disconnected,
        Self::Connecting,
        Self::Connected,
        Self::Failed,
    ];
}

pub fn visual_state(observed: Option<VpnStatus>) -> VisualState {
    match observed {
        None | Some(VpnStatus::Loading) => VisualState::Neutral,
        Some(VpnStatus::Off | VpnStatus::NoNetwork) => VisualState::Disconnected,
        Some(VpnStatus::TurningOn | VpnStatus::SigningIn) => VisualState::Connecting,
        Some(VpnStatus::Online) => VisualState::Connected,
        Some(VpnStatus::Failed | VpnStatus::NoDaemon) => VisualState::Failed,
    }
}
