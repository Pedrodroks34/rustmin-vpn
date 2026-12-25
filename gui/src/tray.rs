#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAvailability {
    Unconfirmed,
    Available,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseAction {
    HideToTray,
    Quit,
}

impl TrayAvailability {
    /// Until the desktop answers. Closing the window in this moment hides it, and it comes back
    /// when there is no tray.
    pub fn at_start(created: bool) -> Self {
        if created {
            Self::Unconfirmed
        } else {
            Self::Unavailable
        }
    }

    pub fn after_probe(registered: bool) -> Self {
        if registered {
            Self::Available
        } else {
            Self::Unavailable
        }
    }

    pub fn usable(self) -> bool {
        match self {
            Self::Unconfirmed | Self::Available => true,
            Self::Unavailable => false,
        }
    }

    pub fn close_action(self, close_to_tray: bool) -> CloseAction {
        if self.usable() && close_to_tray {
            CloseAction::HideToTray
        } else {
            CloseAction::Quit
        }
    }

    pub fn hides_when_minimized(self, minimize_to_tray: bool) -> bool {
        self.usable() && minimize_to_tray
    }

    pub fn must_restore_window(self, window_visible: bool) -> bool {
        !self.usable() && !window_visible
    }
}
