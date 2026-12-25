use std::pin::Pin;
use std::time::Duration;
use zbus::export::futures_core::Stream;
use zbus::zvariant::OwnedValue;
use zbus::{Connection, MatchRule, MessageStream};

const WATCHER: &str = "org.kde.StatusNotifierWatcher";
const WATCHER_PATH: &str = "/StatusNotifierWatcher";
const PORTAL: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
const PORTAL_SETTINGS: &str = "org.freedesktop.portal.Settings";
const STANDARD_APPEARANCE: &str = "org.freedesktop.appearance";
const PLASMA_APPEARANCE: &str = "org.kde.kdeglobals.KDE";
const KLIPPER: &str = "org.kde.klipper";
const KLIPPER_PATH: &str = "/klipper";
const KLIPPER_INTERFACE: &str = "org.kde.klipper.klipper";
const CALL_TIMEOUT: Duration = Duration::from_secs(2);
const PROBE_INTERVAL: Duration = Duration::from_millis(150);

pub async fn tray_item_registered(attempts: u32) -> bool {
    let probe = async {
        let connection = Connection::session().await.ok()?;
        for attempt in 0..attempts {
            if attempt > 0 {
                tokio::time::sleep(PROBE_INTERVAL).await;
            }
            if own_item_listed(&connection).await == Some(true) {
                return Some(true);
            }
        }
        None
    };
    let limit = CALL_TIMEOUT + PROBE_INTERVAL * attempts;
    matches!(tokio::time::timeout(limit, probe).await, Ok(Some(true)))
}

/// True when the tray of the desktop answers now. The library of the icon would wait without a
/// limit for one that hangs, and it never tries again after it found none.
pub async fn tray_can_be_asked() -> bool {
    let question = async {
        let connection = Connection::session().await.ok()?;
        own_item_listed(&connection).await
    };
    matches!(
        tokio::time::timeout(CALL_TIMEOUT, question).await,
        Ok(Some(_))
    )
}

async fn own_item_listed(connection: &Connection) -> Option<bool> {
    let reply = connection
        .call_method(
            Some(WATCHER),
            WATCHER_PATH,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(WATCHER, "RegisteredStatusNotifierItems"),
        )
        .await
        .ok()?;
    let value: OwnedValue = reply.body().deserialize().ok()?;
    let items = Vec::<String>::try_from(value).ok()?;
    let process = std::process::id();
    for item in items {
        let service = item.split('/').next().unwrap_or_default();
        if is_own_item_name(service, process)
            || owner_process(connection, service).await == Some(process)
        {
            return Some(true);
        }
    }
    Some(false)
}

pub fn is_own_item_name(service: &str, process: u32) -> bool {
    service
        .strip_prefix("org.kde.StatusNotifierItem-")
        .and_then(|rest| rest.split_once('-'))
        .is_some_and(|(owner, _)| owner.parse() == Ok(process))
}

async fn owner_process(connection: &Connection, service: &str) -> Option<u32> {
    if service.is_empty() {
        return None;
    }
    connection
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "GetConnectionUnixProcessID",
            &service,
        )
        .await
        .ok()?
        .body()
        .deserialize()
        .ok()
}

/// Asks the clipboard manager of Plasma to hold a text. Other desktops have no such service.
pub async fn set_clipboard(content: &str) -> bool {
    let request = async {
        let connection = Connection::session().await.ok()?;
        connection
            .call_method(
                Some(KLIPPER),
                KLIPPER_PATH,
                Some(KLIPPER_INTERFACE),
                "setClipboardContents",
                &content,
            )
            .await
            .ok()
    };
    matches!(
        tokio::time::timeout(CALL_TIMEOUT, request).await,
        Ok(Some(_))
    )
}

/// What the desktop asks of every application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Appearance {
    pub reduced_motion: bool,
    pub high_contrast: bool,
}

/// Tells the choices of the desktop now and after each change. It ends only with its task.
pub async fn follow_appearance(mut tell: impl FnMut(Appearance)) {
    // The changes are watched before the first question, so that none is missed.
    let changes = setting_changes().await;
    let mut known = appearance().await;
    tell(known);
    let Some(mut changes) = changes else { return };
    loop {
        let next = std::future::poll_fn(|cx| Pin::new(&mut changes).poll_next(cx));
        let Some(message) = next.await else { return };
        let concerns_us = message.is_ok_and(|message| {
            let body = message.body();
            let changed = body.deserialize::<(String, String, OwnedValue)>();
            changed.is_ok_and(|(namespace, _, _)| {
                [STANDARD_APPEARANCE, PLASMA_APPEARANCE].contains(&namespace.as_str())
            })
        });
        if concerns_us {
            let now = appearance().await;
            if now != known {
                known = now;
                tell(known);
            }
        }
    }
}

async fn setting_changes() -> Option<MessageStream> {
    let connection = Connection::session().await.ok()?;
    let rule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .path(PORTAL_PATH)
        .ok()?
        .interface(PORTAL_SETTINGS)
        .ok()?
        .member("SettingChanged")
        .ok()?
        .build();
    MessageStream::for_match_rule(rule, &connection, Some(16))
        .await
        .ok()
}

pub async fn appearance() -> Appearance {
    let query = async {
        let connection = Connection::session().await.ok()?;
        let standard = setting(&connection, STANDARD_APPEARANCE, "reduced-motion")
            .await
            .and_then(|value| u32::try_from(value).ok());
        let plasma = setting(&connection, PLASMA_APPEARANCE, "AnimationDurationFactor")
            .await
            .and_then(|value| String::try_from(value).ok());
        let contrast = setting(&connection, STANDARD_APPEARANCE, "contrast")
            .await
            .and_then(|value| u32::try_from(value).ok());
        Some(Appearance {
            reduced_motion: prefers_reduced_motion(standard, plasma.as_deref()),
            high_contrast: contrast == Some(1),
        })
    };
    tokio::time::timeout(CALL_TIMEOUT, query)
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
}

pub fn prefers_reduced_motion(standard: Option<u32>, plasma_factor: Option<&str>) -> bool {
    standard == Some(1)
        || plasma_factor
            .and_then(|factor| factor.trim().parse::<f64>().ok())
            .is_some_and(|factor| factor <= 0.0)
}

async fn setting(connection: &Connection, namespace: &str, key: &str) -> Option<OwnedValue> {
    connection
        .call_method(
            Some(PORTAL),
            PORTAL_PATH,
            Some(PORTAL_SETTINGS),
            "ReadOne",
            &(namespace, key),
        )
        .await
        .ok()?
        .body()
        .deserialize()
        .ok()
}
