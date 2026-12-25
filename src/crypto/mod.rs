pub mod md4;
pub mod record_cipher;

use serde::{Deserialize, Serialize};

/// Part of the configuration file format. Records are always encrypted: no value here turns
/// the cipher off.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptoChannelConfig {
    pub enabled: bool,
    pub compression: bool,
}

impl Default for CryptoChannelConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            compression: false,
        }
    }
}
