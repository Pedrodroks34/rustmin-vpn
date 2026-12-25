use crate::Result;
use anyhow::Context;
use serde::{Deserialize, Serialize};

const FORMER_INTERFACE: &str = "radmin0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub version: String,
    pub interface: crate::tunnel::TunnelConfig,
    pub discovery: crate::discovery::DiscoveryConfig,
    pub crypto: crate::crypto::CryptoChannelConfig,
    pub transport: crate::transport::ChannelConfig,
    pub auto_connect: bool,
    pub log_level: String,
    pub server: ServerConfig,
    pub identity: IdentityConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityConfig {
    pub device_id: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub address: String,
    pub port: u16,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            address: "148.113.190.78".to_string(),
            port: 17301,
        }
    }
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            device_id: "radmin-device".to_string(),
            password: "radmin-password".to_string(),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            interface: crate::tunnel::TunnelConfig::default(),
            discovery: crate::discovery::DiscoveryConfig {
                doh_endpoint: None,
                resolvers: vec![
                    "1.1.1.1".parse().unwrap(),
                    "8.8.8.8".parse().unwrap(),
                    "9.9.9.9".parse().unwrap(),
                ],
                ros_hostname: None,
            },
            crypto: crate::crypto::CryptoChannelConfig {
                enabled: true,
                compression: false,
            },
            transport: crate::transport::ChannelConfig::default(),
            auto_connect: false,
            log_level: "info".to_string(),
            server: ServerConfig::default(),
            identity: IdentityConfig::default(),
        }
    }
}

pub fn load(path: &std::path::Path) -> Result<Config> {
    let content = match std::fs::read_to_string(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Config::default());
        }
        content => content
            .with_context(|| format!("the configuration {} cannot be read", path.display()))?,
    };
    // The error of the parser quotes the line, which may hold a password. Only its place is told.
    let mut config: Config = toml::from_str(&content).map_err(|error: toml::de::Error| {
        let before = error.span().and_then(|span| content.get(..span.start));
        anyhow::anyhow!(
            "the configuration {} is not valid near line {}",
            path.display(),
            before.unwrap_or_default().matches('\n').count() + 1
        )
    })?;
    // Default of the packages before the change of names. The upgrade copies their file.
    if config.interface.interface_name == FORMER_INTERFACE {
        config.interface.interface_name = crate::tunnel::TunnelConfig::default().interface_name;
    }
    Ok(config)
}

pub fn save(path: &std::path::Path, config: &Config) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let content = toml::to_string_pretty(config)?;
    std::fs::write(path, content)?;
    Ok(())
}

fn user_config_root() -> std::path::PathBuf {
    let home = std::env::var_os("HOME").map_or_else(|| ".".into(), std::path::PathBuf::from);
    home.join(".config")
}

/// Directory of the device identity for the CLI and for a daemon without systemd.
pub fn user_data_dir() -> std::path::PathBuf {
    data_dir_in(&user_config_root())
}

/// Default configuration file of the CLI and of a daemon without systemd.
pub fn user_config_file() -> std::path::PathBuf {
    config_file_in(&user_config_root())
}

const CURRENT_DIR: &str = "rustmin-vpn";
/// Used before the program was called Rustmin VPN.
const LEGACY_DIR: &str = "radmin-vpn";

/// The old directory stays in use while it holds an identity and the new one does not.
/// Otherwise this device would register again. Only identity files count: a configuration
/// in the new directory must not hide an identity in the old one.
fn data_dir_in(root: &std::path::Path) -> std::path::PathBuf {
    pick(root, &["identity", "identidade.txt"])
}

fn config_file_in(root: &std::path::Path) -> std::path::PathBuf {
    pick(root, &["config.toml"]).join("config.toml")
}

fn pick(root: &std::path::Path, names: &[&str]) -> std::path::PathBuf {
    let has = |dir: &std::path::Path| {
        names
            .iter()
            .any(|name| dir.join(name).symlink_metadata().is_ok())
    };
    let (current, legacy) = (root.join(CURRENT_DIR), root.join(LEGACY_DIR));
    if !has(&current) && has(&legacy) {
        legacy
    } else {
        current
    }
}

#[cfg(test)]
mod user_path_tests {
    use super::{config_file_in, data_dir_in};
    use std::path::PathBuf;

    fn directories(name: &str) -> (PathBuf, PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!("rustmin-{name}-{}", std::process::id()));
        let (current, legacy) = (base.join("rustmin-vpn"), base.join("radmin-vpn"));
        std::fs::create_dir_all(&current).unwrap();
        std::fs::create_dir_all(&legacy).unwrap();
        (base, current, legacy)
    }

    #[test]
    fn an_old_directory_stays_in_use_until_the_new_one_has_an_identity() {
        let (base, current, legacy) = directories("data-dir");
        assert_eq!(data_dir_in(&base), current);
        std::fs::write(legacy.join("identidade.txt"), "x").unwrap();
        assert_eq!(data_dir_in(&base), legacy);
        std::fs::write(current.join("identity"), "x").unwrap();
        assert_eq!(data_dir_in(&base), current);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_new_configuration_does_not_hide_an_old_identity() {
        let (base, current, legacy) = directories("config-file");
        std::fs::write(legacy.join("identity"), "x").unwrap();
        assert_eq!(config_file_in(&base), current.join("config.toml"));
        std::fs::write(legacy.join("config.toml"), "x").unwrap();
        assert_eq!(config_file_in(&base), legacy.join("config.toml"));
        std::fs::write(current.join("config.toml"), "x").unwrap();
        assert_eq!(config_file_in(&base), current.join("config.toml"));
        assert_eq!(data_dir_in(&base), legacy);
        std::fs::remove_dir_all(&base).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copied_configuration_uses_the_current_interface_name() {
        let path = std::env::temp_dir().join(format!("rustmin-config-{}.toml", std::process::id()));
        for (stored, used) in [
            ("radmin0", "rustmin0"),
            ("rustmin0", "rustmin0"),
            ("vpn7", "vpn7"),
        ] {
            let mut config = Config::default();
            config.interface.interface_name = stored.to_string();
            save(&path, &config).unwrap();
            let read = load(&path).unwrap();
            assert_eq!(read.interface.interface_name, used);
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn an_invalid_configuration_names_the_line_and_not_its_content() {
        let path =
            std::env::temp_dir().join(format!("rustmin-config-bad-{}.toml", std::process::id()));
        for bad in [
            "version = \"1\"\npassword = marker-secret\n",
            "version = \"1\"\nauto_connect = \"marker-secret\"\n",
        ] {
            std::fs::write(&path, bad).unwrap();
            let error = format!("{:?}", load(&path).unwrap_err());
            assert!(error.contains("near line 2"), "{error}");
            assert!(!error.contains("marker-secret"), "{error}");
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn only_a_missing_file_gives_the_defaults() {
        let dir = std::env::temp_dir().join(format!("rustmin-config-dir-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(load(&dir.join("missing.toml")).is_ok());
        assert!(load(&dir).is_err(), "a directory is not a configuration");
        std::fs::remove_dir(&dir).unwrap();
    }
}
