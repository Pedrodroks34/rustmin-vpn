use super::types::{Address, UnavailableReason};

pub const MAX_DISPLAY_NAME_CHARS: usize = 64;

pub fn display_name(name: &str) -> String {
    let clean = strip_display_controls(name);
    if clean.chars().count() <= MAX_DISPLAY_NAME_CHARS {
        return clean;
    }
    let mut short: String = clean.chars().take(MAX_DISPLAY_NAME_CHARS - 1).collect();
    short.push('…');
    short
}

pub fn strip_display_controls(text: &str) -> String {
    text.chars().filter(|c| !is_display_control(*c)).collect()
}

/// Characters without a picture of their own, which could make one name look like another. The
/// joiners U+200C and U+200D stay, because some scripts and many emoji are not readable without
/// them.
fn is_display_control(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{180e}'
                | '\u{200b}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{e0001}'
        )
}

pub fn utc_clock() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86_400;
    let remainder = secs % 86_400;
    let h = remainder / 3_600;
    let m = (remainder % 3_600) / 60;
    let s = remainder % 60;
    let (year, month, day) = civil_from_days(days as i64);
    format!("{year:04}-{month:02}-{day:02} {h:02}:{m:02}:{s:02}")
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

pub fn format_duration(seconds: u64) -> String {
    if seconds < 60 {
        return format!("{seconds}s");
    }
    if seconds < 3_600 {
        return format!("{}m {}s", seconds / 60, seconds % 60);
    }
    format!(
        "{}h {}m {}s",
        seconds / 3_600,
        (seconds % 3_600) / 60,
        seconds % 60
    )
}

pub fn mac_or_unavailable(value: &Option<[u8; 6]>, reason: UnavailableReason) -> String {
    match value {
        Some(m) => format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        ),
        None => unavailable_text(reason),
    }
}

pub fn address_text(address: &Address) -> String {
    match address {
        Address::Known { ip, mac } => match mac {
            Some(m) => format!("{ip} ({m})"),
            None => ip.clone(),
        },
        Address::Unavailable { reason } => unavailable_text(*reason),
    }
}

pub fn unavailable_text(reason: UnavailableReason) -> String {
    match reason {
        UnavailableReason::NoDataPlane => "not available: no data plane".to_string(),
        UnavailableReason::NoDaemon => "not available: no service".to_string(),
        UnavailableReason::NeedsPrivilege => "not available: needs privileges".to_string(),
    }
}
