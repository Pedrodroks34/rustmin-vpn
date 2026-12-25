//! Peers that the daemon knows: the network each one came from and whether the server announced
//! it. A link and its cipher live in `peer::link` and `peer::channel`, never here.

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerState {
    Disconnected,
    Discovered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownPeer {
    pub nid: [u8; 16],
    pub state: PeerState,
}

#[derive(Debug, Default)]
pub struct PeerRegistry {
    peers: HashMap<u64, KnownPeer>,
}

impl PeerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces an existing entry and returns it.
    pub fn add_peer(&mut self, rid: u64, nid: [u8; 16]) -> Option<KnownPeer> {
        let state = PeerState::Disconnected;
        self.peers.insert(rid, KnownPeer { nid, state })
    }

    pub fn get(&self, rid: u64) -> Option<&KnownPeer> {
        self.peers.get(&rid)
    }

    pub fn peer_discovered(&mut self, rid: u64) -> bool {
        match self.peers.get_mut(&rid) {
            Some(peer) => {
                peer.state = PeerState::Discovered;
                true
            }
            None => false,
        }
    }

    pub fn remove_peer(&mut self, rid: u64) -> Option<KnownPeer> {
        self.peers.remove(&rid)
    }

    pub fn list_peers(&self) -> Vec<u64> {
        let mut rids: Vec<u64> = self.peers.keys().copied().collect();
        rids.sort_unstable();
        rids
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peers_are_added_listed_and_removed() {
        let mut registry = PeerRegistry::new();
        for rid in [300, 100, 200] {
            assert!(registry.add_peer(rid, [rid as u8; 16]).is_none());
        }
        assert_eq!(registry.list_peers(), [100, 200, 300]);
        assert_eq!(registry.get(200).unwrap().nid, [200; 16]);
        assert_eq!(registry.remove_peer(200).unwrap().nid, [200; 16]);
        assert!(registry.get(200).is_none());
        assert!(registry.remove_peer(200).is_none());
        assert_eq!(registry.list_peers(), [100, 300]);
    }

    #[test]
    fn a_repeated_rid_replaces_the_entry() {
        let mut registry = PeerRegistry::new();
        registry.add_peer(7, [1; 16]);
        assert!(registry.peer_discovered(7));
        let old = registry.add_peer(7, [2; 16]).unwrap();
        assert_eq!((old.nid, old.state), ([1; 16], PeerState::Discovered));
        assert_eq!(registry.get(7).unwrap().state, PeerState::Disconnected);
        assert_eq!(registry.list_peers(), [7]);
    }

    #[test]
    fn only_a_known_peer_is_discovered() {
        let mut registry = PeerRegistry::new();
        assert!(!registry.peer_discovered(9));
        assert!(registry.list_peers().is_empty());
    }

    /// The daemon answers these names over the socket.
    #[test]
    fn state_names_are_a_contract() {
        assert_eq!(format!("{:?}", PeerState::Disconnected), "Disconnected");
        assert_eq!(format!("{:?}", PeerState::Discovered), "Discovered");
    }
}
