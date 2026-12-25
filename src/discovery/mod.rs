use serde::{Deserialize, Serialize};

/// Part of the configuration file. Nothing reads these values yet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryConfig {
    pub doh_endpoint: Option<String>,
    pub resolvers: Vec<String>,
    pub ros_hostname: Option<String>,
}
