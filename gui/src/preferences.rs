use serde::{Deserialize, Serialize};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WindowMode {
    #[default]
    #[serde(rename = "completo")]
    Full,
    #[serde(rename = "compacto")]
    Compact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StartupMode {
    #[serde(rename = "completo")]
    Full,
    #[serde(rename = "compacto")]
    Compact,
    #[default]
    #[serde(rename = "ultimo")]
    Last,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Scheme {
    #[default]
    #[serde(rename = "sistema")]
    System,
    #[serde(rename = "escuro")]
    Dark,
    #[serde(rename = "claro")]
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    PtBr,
    #[default]
    En,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WindowSize {
    #[serde(rename = "largura")]
    pub width: f32,
    #[serde(rename = "altura")]
    pub height: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Preferences {
    #[serde(rename = "modo")]
    pub mode: WindowMode,
    #[serde(rename = "modo_inicial")]
    pub startup_mode: StartupMode,
    #[serde(rename = "tema")]
    pub theme: String,
    #[serde(rename = "esquema")]
    pub scheme: Scheme,
    #[serde(rename = "idioma", default = "language_of_older_files")]
    pub language: Language,
    #[serde(rename = "lembrar_tamanho")]
    pub remember_size: bool,
    #[serde(rename = "tamanho_completo")]
    pub full_size: Option<WindowSize>,
    #[serde(rename = "tamanho_compacto")]
    pub compact_size: Option<WindowSize>,
    #[serde(rename = "minimizar_para_bandeja")]
    pub minimize_to_tray: bool,
    #[serde(rename = "fechar_para_bandeja")]
    pub close_to_tray: bool,
    #[serde(rename = "notificacoes")]
    pub notifications: bool,
    #[serde(rename = "diagnostico_avancado")]
    pub advanced_diagnostics: bool,
    #[serde(rename = "mostrar_offline")]
    pub show_offline: bool,
    #[serde(rename = "medir_latencia")]
    pub measure_latency: bool,
    #[serde(rename = "intervalo_s")]
    pub interval_s: u64,
    #[serde(rename = "reduzir_transparencia")]
    pub reduce_transparency: bool,
    #[serde(rename = "reduzir_movimento")]
    pub reduce_motion: bool,
    pub socket: Option<String>,
}

/// A settings file without a language is from the time when Portuguese was the default.
fn language_of_older_files() -> Language {
    Language::PtBr
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            mode: WindowMode::Full,
            startup_mode: StartupMode::Last,
            theme: "violet".into(),
            scheme: Scheme::System,
            language: Language::En,
            remember_size: true,
            full_size: None,
            compact_size: None,
            minimize_to_tray: false,
            close_to_tray: false,
            notifications: false,
            advanced_diagnostics: false,
            show_offline: true,
            measure_latency: true,
            interval_s: 1,
            reduce_transparency: false,
            reduce_motion: false,
            socket: None,
        }
    }
}

impl Preferences {
    pub fn startup_window_mode(&self) -> WindowMode {
        match self.startup_mode {
            StartupMode::Full => WindowMode::Full,
            StartupMode::Compact => WindowMode::Compact,
            StartupMode::Last => self.mode,
        }
    }

    pub fn normalized(mut self) -> Self {
        if !matches!(self.interval_s, 1 | 2 | 5) {
            self.interval_s = 1;
        }
        if !crate::themes::PRESETS.contains(&self.theme.as_str()) {
            self.theme = "violet".into();
        }
        for size in [&mut self.full_size, &mut self.compact_size] {
            if size.is_some_and(|t| {
                !(t.width.is_finite() && t.height.is_finite())
                    || t.width < 200.0
                    || t.height < 200.0
                    || t.width > 10_000.0
                    || t.height > 10_000.0
            }) {
                *size = None;
            }
        }
        self.socket = self.socket.filter(|s| !s.trim().is_empty());
        self
    }
}

pub fn default_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("rustmin-gui").join("settings.json"))
}

/// Settings written before the program was called Rustmin VPN. They are read once and never changed.
fn legacy_path(path: &Path) -> Option<PathBuf> {
    let directory = path.parent()?;
    (directory.file_name()? == "rustmin-gui").then(|| {
        directory
            .with_file_name("radmin-vpn-gui")
            .join("settings.json")
    })
}

const OLD_DEFAULT_SOCKETS: [&str; 2] = ["/run/radmin-vpn/gui.sock", "/run/rustmin-vpn/gui.sock"];

/// Why the settings of the user are not in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadProblem {
    /// The file is not valid. It was copied here before anything writes over it.
    Kept(PathBuf),
    /// The file could not be read or copied, so it must not be replaced.
    Untouched { kind: ErrorKind, text: String },
    /// The same, because there are too many copies already.
    TooManyCopies,
}

impl LoadProblem {
    fn untouched(error: &std::io::Error) -> Self {
        Self::Untouched {
            kind: error.kind(),
            text: error.to_string(),
        }
    }

    /// Nothing may be saved over the file.
    pub fn forbids_saving(&self) -> bool {
        !matches!(self, Self::Kept(_))
    }
}

/// The language of settings that are not valid as a whole, for the message about them.
fn language_of(bytes: &[u8]) -> Language {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|mut value| serde_json::from_value(value.get_mut("idioma")?.take()).ok())
        .unwrap_or_default()
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Loaded {
    pub prefs: Preferences,
    pub problem: Option<LoadProblem>,
}

pub fn load(path: &Path) -> Preferences {
    load_with_problem(path).prefs
}

pub fn load_with_problem(path: &Path) -> Loaded {
    let read = match (std::fs::read(path), legacy_path(path)) {
        (Err(e), Some(old)) if e.kind() == ErrorKind::NotFound => std::fs::read(old),
        (read, _) => read,
    };
    let (prefs, problem) = match read {
        Ok(bytes) => match serde_json::from_slice::<Preferences>(&bytes) {
            Ok(prefs) => (prefs, None),
            Err(_) => {
                let prefs = Preferences {
                    language: language_of(&bytes),
                    ..Preferences::default()
                };
                (prefs, Some(keep_invalid(path, &bytes)))
            }
        },
        Err(e) if e.kind() == ErrorKind::NotFound => (Preferences::default(), None),
        Err(e) => (Preferences::default(), Some(LoadProblem::untouched(&e))),
    };
    let mut prefs = prefs;
    // An old default socket no longer exists, so a saved copy of it is not a choice to keep.
    if prefs
        .socket
        .as_deref()
        .is_some_and(|path| OLD_DEFAULT_SOCKETS.contains(&path))
    {
        prefs.socket = None;
    }
    Loaded {
        prefs: prefs.normalized(),
        problem,
    }
}

/// The same broken file is read at each start until the settings are saved again, so a copy with
/// the same content is enough.
fn keep_invalid(path: &Path, bytes: &[u8]) -> LoadProblem {
    // Settings of the old name are in another folder, and this one may not exist yet.
    if let Err(e) = create_folder_of(path) {
        return LoadProblem::untouched(&e);
    }
    for number in 1..=9 {
        let copy = path.with_file_name(format!("settings.json.invalid-{number}"));
        if std::fs::read(&copy).is_ok_and(|kept| kept == bytes) {
            return LoadProblem::Kept(copy);
        }
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&copy)
            .and_then(|mut file| file.write_all(bytes));
        match written {
            Ok(()) => return LoadProblem::Kept(copy),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return LoadProblem::untouched(&e),
        }
    }
    LoadProblem::TooManyCopies
}

/// The folder of the settings, which only the user can open.
fn create_folder_of(path: &Path) -> std::io::Result<&Path> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("the path of the settings has no directory"))?;
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

pub fn save(path: &Path, prefs: &Preferences) -> std::io::Result<()> {
    let dir = create_folder_of(path)?;
    let temp_path = dir.join(".settings.json.tmp");
    let body = serde_json::to_vec_pretty(prefs).map_err(std::io::Error::other)?;
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temp_path)?;
        file.write_all(&body)?;
        file.sync_all()?;
    }
    std::fs::rename(&temp_path, path)
}

/// A socket is an absolute path that the system accepts.
pub fn socket_path_problem(path: &str) -> Option<SocketPathProblem> {
    // `sun_path` has 108 bytes and ends with a zero byte.
    const MAX_SOCKET_PATH: usize = 107;
    if !path.starts_with('/') || path.chars().any(char::is_control) {
        Some(SocketPathProblem::NotAbsolute)
    } else if path.len() > MAX_SOCKET_PATH {
        Some(SocketPathProblem::TooLong)
    } else if Path::new(path).is_dir() {
        Some(SocketPathProblem::Directory)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketPathProblem {
    NotAbsolute,
    TooLong,
    Directory,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_settings_are_kept_before_they_can_be_replaced() {
        let base = std::env::temp_dir().join(format!("rustmin-invalid-{}", std::process::id()));
        let path = base.join("rustmin-gui").join("settings.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        for (number, content) in [
            (1, "{\"tema\": 5"),
            (1, "{\"tema\": 5"),
            (2, "not settings"),
        ] {
            std::fs::write(&path, content).unwrap();
            let loaded = load_with_problem(&path);
            assert_eq!(loaded.prefs, Preferences::default());
            let copy = path.with_file_name(format!("settings.json.invalid-{number}"));
            assert_eq!(loaded.problem, Some(LoadProblem::Kept(copy.clone())));
            save(&path, &loaded.prefs).unwrap();
            assert_eq!(std::fs::read_to_string(copy).unwrap(), content);
            assert_eq!(load_with_problem(&path).problem, None);
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let problem = load_with_problem(&path).problem.unwrap();
        assert!(problem.forbids_saving());
        assert!(matches!(
            problem,
            LoadProblem::Untouched {
                kind: ErrorKind::IsADirectory,
                ..
            }
        ));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn invalid_settings_of_the_old_name_are_kept_in_the_new_folder() {
        let base = std::env::temp_dir().join(format!("rustmin-old-{}", std::process::id()));
        let old = base.join("radmin-vpn-gui").join("settings.json");
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        let content = r#"{"idioma":"pt_br","intervalo_s":-1}"#;
        std::fs::write(&old, content).unwrap();
        let path = base.join("rustmin-gui").join("settings.json");
        let loaded = load_with_problem(&path);
        let copy = path.with_file_name("settings.json.invalid-1");
        assert_eq!(loaded.problem, Some(LoadProblem::Kept(copy.clone())));
        assert_eq!(loaded.prefs.language, Language::PtBr);
        assert_eq!(std::fs::read_to_string(copy).unwrap(), content);
        assert_eq!(std::fs::read_to_string(old).unwrap(), content);
        let folder = std::fs::metadata(path.parent().unwrap()).unwrap();
        assert_eq!(folder.permissions().mode() & 0o777, 0o700);
        save(&path, &loaded.prefs).unwrap();
        assert_eq!(load_with_problem(&path).problem, None);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn settings_from_before_the_new_choices_keep_their_values() {
        let old =
            r#"{"modo":"compacto","tema":"glass","idioma":"pt_br","fechar_para_bandeja":true}"#;
        let prefs: Preferences = serde_json::from_str(old).unwrap();
        assert_eq!(prefs.mode, WindowMode::Compact);
        assert!(prefs.close_to_tray && prefs.theme == "glass");
        assert!(!prefs.reduce_transparency && !prefs.reduce_motion);
        assert_eq!(prefs.language, Language::PtBr);
        let without: Preferences = serde_json::from_str(r#"{"modo":"compacto"}"#).unwrap();
        assert_eq!(without.language, Language::PtBr);
        assert_eq!(Preferences::default().language, Language::En);
    }

    #[test]
    fn a_socket_path_is_checked_before_it_is_used() {
        assert_eq!(socket_path_problem("/run/rustmin-vpn/daemon.sock"), None);
        let check = |path: &str| socket_path_problem(path);
        assert_eq!(check("daemon.sock"), Some(SocketPathProblem::NotAbsolute));
        assert_eq!(check("/run/a\nb"), Some(SocketPathProblem::NotAbsolute));
        assert_eq!(check("/"), Some(SocketPathProblem::Directory));
        let long = format!("/{}", "a".repeat(107));
        assert_eq!(check(&long), Some(SocketPathProblem::TooLong));
        assert_eq!(check(&long[..107]), None);
    }

    #[test]
    fn an_old_default_socket_is_dropped_and_another_one_is_kept() {
        let base = std::env::temp_dir().join(format!("rustmin-socket-{}", std::process::id()));
        let old = base.join("radmin-vpn-gui").join("settings.json");
        let new = base.join("rustmin-gui").join("settings.json");
        for (file, saved, expected) in [
            (&old, "/run/radmin-vpn/gui.sock", None),
            (&old, "/tmp/other.sock", Some("/tmp/other.sock")),
            (&new, "/run/rustmin-vpn/gui.sock", None),
            (&new, "/tmp/other.sock", Some("/tmp/other.sock")),
        ] {
            let prefs = Preferences {
                socket: Some(saved.to_string()),
                ..Default::default()
            };
            save(file, &prefs).unwrap();
            assert_eq!(load(&new).socket.as_deref(), expected);
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn settings_of_the_old_name_are_read_until_new_ones_exist() {
        let base = std::env::temp_dir().join(format!("rustmin-prefs-{}", std::process::id()));
        let old = base.join("radmin-vpn-gui").join("settings.json");
        let new = base.join("rustmin-gui").join("settings.json");
        let mut prefs = Preferences {
            interval_s: 5,
            ..Default::default()
        };
        save(&old, &prefs).unwrap();
        assert_eq!(load(&new).interval_s, 5);
        prefs.interval_s = 2;
        save(&new, &prefs).unwrap();
        assert_eq!(load(&new).interval_s, 2);
        assert_eq!(load(&old).interval_s, 5);
        std::fs::remove_dir_all(&base).unwrap();
    }
}
