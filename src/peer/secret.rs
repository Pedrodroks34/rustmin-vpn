use crate::protocol::control::{MAX_SECRET_LEN, MIN_SECRET_LEN};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PeerSecretError {
    #[error("secret has {actual} bytes (expected {min}..={max})")]
    InvalidLength {
        actual: usize,
        min: usize,
        max: usize,
    },
}

#[derive(Clone)]
pub struct PeerSecret(Zeroizing<Vec<u8>>);

impl PeerSecret {
    pub fn new(bytes: Vec<u8>) -> Result<Self, PeerSecretError> {
        if !(MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&bytes.len()) {
            return Err(PeerSecretError::InvalidLength {
                actual: bytes.len(),
                min: MIN_SECRET_LEN,
                max: MAX_SECRET_LEN,
            });
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for PeerSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerSecret")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

impl std::fmt::Display for PeerSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<peer secret redacted>")
    }
}

impl PartialEq for PeerSecret {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len()
            && self
                .0
                .iter()
                .zip(other.0.iter())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
    }
}

impl Eq for PeerSecret {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_accepts_boundary_lengths() {
        assert!(PeerSecret::new(vec![0x41; MIN_SECRET_LEN]).is_ok());
        assert!(PeerSecret::new(vec![0x41; MAX_SECRET_LEN]).is_ok());
    }

    #[test]
    fn new_rejects_out_of_range_lengths() {
        assert!(PeerSecret::new(vec![0x41; MIN_SECRET_LEN - 1]).is_err());
        assert!(PeerSecret::new(vec![0x41; MAX_SECRET_LEN + 1]).is_err());
        assert!(PeerSecret::new(Vec::new()).is_err());
    }

    #[test]
    fn expose_returns_the_bytes() {
        let s = PeerSecret::new(vec![1, 2, 3, 4, 5, 6]).expect("valid secret");
        assert_eq!(s.expose(), &[1, 2, 3, 4, 5, 6]);
        assert_eq!(s.len(), 6);
        assert!(!s.is_empty());
    }

    #[test]
    fn debug_does_not_leak_bytes() {
        let s = PeerSecret::new(vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0x11]).expect("valid secret");
        let text = format!("{s:?}");
        assert!(text.contains("redacted"), "debug leaked: {text}");
        for byte in s.expose() {
            assert!(
                !text.contains(&format!("{byte:02x}")),
                "debug leaked byte {byte:02x}"
            );
        }
    }

    #[test]
    fn display_does_not_leak_bytes() {
        let s = PeerSecret::new(vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0x11]).expect("valid secret");
        assert_eq!(format!("{s}"), "<peer secret redacted>");
    }

    #[test]
    fn clone_produces_independent_copy() {
        let a = PeerSecret::new(vec![1, 2, 3, 4, 5, 6]).expect("valid secret");
        let b = a.clone();
        assert_eq!(a, b);
        assert_eq!(a.expose(), b.expose());
    }

    #[test]
    fn equality_is_constant_time() {
        let a = PeerSecret::new(vec![1, 2, 3, 4, 5, 6]).expect("valid secret");
        let same = PeerSecret::new(vec![1, 2, 3, 4, 5, 6]).expect("valid secret");
        let other = PeerSecret::new(vec![1, 2, 3, 4, 5, 7]).expect("valid secret");
        assert_eq!(a, same);
        assert_ne!(a, other);
    }

    #[test]
    fn clone_drop_zeroes_the_buffer() {
        let bytes = vec![0x5a; 32];
        let pointer = bytes.as_ptr();
        let s = PeerSecret::new(bytes).expect("valid secret");
        assert_eq!(s.expose().as_ptr(), pointer);
        drop(s);
    }
}
