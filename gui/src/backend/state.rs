use super::types::*;
use std::collections::VecDeque;

const MAX_EVENTS: usize = 40;

#[derive(Debug, Clone)]
pub struct SessionModel {
    pub snapshot: DaemonSnapshot,
    pub action_in_progress: bool,
    pub last_action: Option<(bool, String)>,
    pub socket_path: String,
    pub use_mock: bool,
    pub interval_s: u64,
}

impl SessionModel {
    pub fn new(socket_path: String, use_mock: bool, interval_s: u64) -> Self {
        Self {
            snapshot: DaemonSnapshot::loading(),
            action_in_progress: false,
            last_action: None,
            socket_path,
            use_mock,
            interval_s,
        }
    }

    pub fn apply(&mut self, incoming: DaemonSnapshot) {
        let mut merged = incoming;
        let mut events: VecDeque<String> = self.snapshot.events.iter().cloned().collect();
        for e in merged.events.iter() {
            if events.iter().any(|x| x == e) {
                continue;
            }
            events.push_front(e.clone());
            while events.len() > MAX_EVENTS {
                events.pop_back();
            }
        }
        let listing: Vec<String> = events.into_iter().collect();
        merged.events = listing;
        self.snapshot = merged;
    }

    pub fn error(&mut self, reason: &str) {
        self.snapshot.availability = DaemonAvailability::Error;
        self.action_in_progress = false;
        self.last_action = Some((false, reason.to_string()));
        let mut events: VecDeque<String> = self.snapshot.events.iter().cloned().collect();
        events.push_front(reason.to_string());
        while events.len() > MAX_EVENTS {
            events.pop_back();
        }
        self.snapshot.events = events.into_iter().collect();
    }

    pub fn unavailable(&mut self, path: &str) {
        self.snapshot = DaemonSnapshot::no_daemon(path);
        self.action_in_progress = false;
    }

    pub fn needs_privilege(&mut self) {
        self.snapshot.availability = DaemonAvailability::NeedsPrivilege;
        self.snapshot.traffic = None;
        self.action_in_progress = false;
    }
}

pub fn error_code(message: &str) -> Option<u32> {
    let end = message.strip_prefix("daemon[")?;
    let (number, _) = end.split_once(']')?;
    number.parse().ok()
}
