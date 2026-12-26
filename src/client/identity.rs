use crate::Result;
use std::collections::HashSet;
use thiserror::Error;

/// The credential is a long-lived secret: the SH password for purposes 4 and 5.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceIdentity {
    pub rid: u64,
    pub vip: [u8; 4],
    pub server: [u8; 4],
    pub name: String,
    pub companion: [u8; 16],
    pub credential: Vec<u8>,
    pub legacy_credential: Option<Vec<u8>>,
}

#[derive(Debug, Error)]
pub enum DeviceIdentityError {
    #[error("invalid identity format: {0}")]
    Format(String),
    #[error("the credential is too short (expected at least 6 bytes, received {0})")]
    ShortCredential(usize),
    #[error("invalid IP: {0}")]
    InvalidIp(String),
    #[error("invalid hex: {0}")]
    InvalidHex(String),
}

/// Characters without a picture of their own. The window has the same list.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'
            | '\u{1160}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{e0001}'
    )
}

impl DeviceIdentity {
    /// What the one-line identity file can store and read back unchanged.
    pub fn is_valid_name(name: &str) -> bool {
        !name.is_empty()
            && name.trim() == name
            && name.encode_utf16().count() <= 255
            && !name.chars().any(char::is_control)
    }

    /// What a user can choose. The official client has the same limit of length. A name that
    /// shows nothing is refused, because the other members would see an empty line.
    pub fn is_valid_new_name(name: &str) -> bool {
        Self::is_valid_name(name)
            && name.encode_utf16().count() <= crate::protocol::control::MAX_NAME_UNITS
            && name.chars().any(|c| !c.is_whitespace() && !is_invisible(c))
    }

    pub fn parse(text: &str) -> Result<Self, DeviceIdentityError> {
        if text.len() > 16384 {
            return Err(DeviceIdentityError::Format("file too large".to_string()));
        }
        let mut fields = HashSet::new();
        let mut rid: Option<u64> = None;
        let mut vip: Option<[u8; 4]> = None;
        let mut server: Option<[u8; 4]> = None;
        let mut name: Option<String> = None;
        let mut companion: Option<[u8; 16]> = None;
        let mut credential: Option<Vec<u8>> = None;
        let mut legacy_credential: Option<Vec<u8>> = None;

        for line in text.lines() {
            let line = line.trim_end_matches(['\r', '\n']);
            let eq = match line.find('=') {
                Some(e) => e,
                None => continue,
            };
            let k = &line[..eq];
            let v = &line[eq + 1..];
            if !fields.insert(k) {
                return Err(DeviceIdentityError::Format(format!(
                    "repeated field: {}",
                    k
                )));
            }

            match k {
                "rid" => {
                    rid = Some(
                        v.parse::<u64>()
                            .map_err(|_| DeviceIdentityError::Format("invalid rid".to_string()))?,
                    )
                }
                "vip" => vip = Some(parse_ip4(v)?),
                "servidor" => server = Some(parse_ip4(v)?),
                "nome" => name = Some(v.to_string()),
                "companion" => companion = Some(parse_hex16(v)?),
                "credencial" => credential = Some(parse_hex_bytes(v)?),
                "legada" => legacy_credential = Some(parse_hex_bytes(v)?),
                _ => {}
            }
        }

        let rid = rid.ok_or_else(|| DeviceIdentityError::Format("no rid".to_string()))?;
        let vip = vip.ok_or_else(|| DeviceIdentityError::Format("no vip".to_string()))?;
        let server =
            server.ok_or_else(|| DeviceIdentityError::Format("no servidor".to_string()))?;
        let name = name.ok_or_else(|| DeviceIdentityError::Format("no nome".to_string()))?;
        let companion =
            companion.ok_or_else(|| DeviceIdentityError::Format("no companion".to_string()))?;
        let credential =
            credential.ok_or_else(|| DeviceIdentityError::Format("no credencial".to_string()))?;

        if rid <= 1000 {
            return Err(DeviceIdentityError::Format("invalid rid".to_string()));
        }
        if !crate::protocol::control::is_assignable_vip(vip) {
            return Err(DeviceIdentityError::Format(
                "vip outside of 26.0.0.0/8".to_string(),
            ));
        }
        if !Self::is_valid_name(&name) {
            return Err(DeviceIdentityError::Format("invalid nome".to_string()));
        }
        if companion.iter().all(|&b| b == 0) {
            return Err(DeviceIdentityError::Format("companion is zero".to_string()));
        }
        if credential.len() < 6 {
            return Err(DeviceIdentityError::ShortCredential(credential.len()));
        }
        if credential.len() > 4096 {
            return Err(DeviceIdentityError::Format(
                "credencial too large".to_string(),
            ));
        }
        if let Some(legacy) = &legacy_credential {
            if legacy.len() > 4096 {
                return Err(DeviceIdentityError::Format("legada too large".to_string()));
            }
        }

        Ok(Self {
            rid,
            vip,
            server,
            name,
            companion,
            credential,
            legacy_credential,
        })
    }

    pub fn write_to<W: std::io::Write>(&self, w: &mut W) -> Result<(), DeviceIdentityError> {
        writeln!(w, "rid={}", self.rid).map_err(|e| DeviceIdentityError::Format(e.to_string()))?;
        writeln!(
            w,
            "vip={}.{}.{}.{}",
            self.vip[0], self.vip[1], self.vip[2], self.vip[3]
        )
        .map_err(|e| DeviceIdentityError::Format(e.to_string()))?;
        writeln!(
            w,
            "servidor={}.{}.{}.{}",
            self.server[0], self.server[1], self.server[2], self.server[3]
        )
        .map_err(|e| DeviceIdentityError::Format(e.to_string()))?;
        writeln!(w, "nome={}", self.name)
            .map_err(|e| DeviceIdentityError::Format(e.to_string()))?;
        writeln!(w, "companion={}", hex_encode(&self.companion))
            .map_err(|e| DeviceIdentityError::Format(e.to_string()))?;
        writeln!(w, "credencial={}", hex_encode(&self.credential))
            .map_err(|e| DeviceIdentityError::Format(e.to_string()))?;
        if let Some(legacy) = &self.legacy_credential {
            writeln!(w, "legada={}", hex_encode(legacy))
                .map_err(|e| DeviceIdentityError::Format(e.to_string()))?;
        }
        Ok(())
    }
}

fn parse_ip4(s: &str) -> Result<[u8; 4], DeviceIdentityError> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return Err(DeviceIdentityError::InvalidIp(format!(
            "expected 4 octets, received {}",
            parts.len()
        )));
    }
    let mut out = [0u8; 4];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || (part.len() > 1 && part.starts_with('0')) {
            return Err(DeviceIdentityError::InvalidIp(part.to_string()));
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DeviceIdentityError::InvalidIp(part.to_string()));
        }
        let val: u8 = part
            .parse()
            .map_err(|_| DeviceIdentityError::InvalidIp(format!("invalid octet: {}", part)))?;
        out[i] = val;
    }
    Ok(out)
}

fn parse_hex16(s: &str) -> Result<[u8; 16], DeviceIdentityError> {
    let bytes = parse_hex_bytes(s)?;
    if bytes.len() != 16 {
        return Err(DeviceIdentityError::Format(format!(
            "expected a companion of 16 bytes, received {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_hex_bytes(s: &str) -> Result<Vec<u8>, DeviceIdentityError> {
    let s = s.trim();
    if !s.is_ascii() {
        return Err(DeviceIdentityError::InvalidHex(
            "character that is not ASCII".to_string(),
        ));
    }
    if !s.len().is_multiple_of(2) {
        return Err(DeviceIdentityError::InvalidHex(
            "odd number of hex digits".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16)
            .map_err(|_| DeviceIdentityError::InvalidHex("invalid digit".to_string()))?;
        out.push(byte);
    }
    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

impl std::fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("rid", &self.rid)
            .field("vip", &self.vip)
            .field("server", &self.server)
            .field("name", &self.name)
            .field("companion", &self.companion)
            .field("credential", &"<redacted>")
            .field(
                "legacy_credential",
                &self.legacy_credential.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl std::fmt::Display for DeviceIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "rid={}", self.rid)?;
        writeln!(
            f,
            "vip={}.{}.{}.{}",
            self.vip[0], self.vip[1], self.vip[2], self.vip[3]
        )?;
        writeln!(
            f,
            "servidor={}.{}.{}.{}",
            self.server[0], self.server[1], self.server[2], self.server[3]
        )?;
        writeln!(f, "nome={}", self.name)?;
        writeln!(f, "companion={}", hex_encode(&self.companion))?;
        writeln!(f, "credencial=<redacted>")?;
        if self.legacy_credential.is_some() {
            writeln!(f, "legada=<redacted>")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identity_parse_write_roundtrip() {
        let original = DeviceIdentity {
            rid: 1001,
            vip: [26, 43, 60, 77],
            server: [203, 0, 113, 4],
            name: "Bancada-07".to_string(),
            companion: hex_decode("fdfd000000000000000000001a2b3c4d")
                .try_into()
                .unwrap(),
            credential: hex_decode(
                "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
            ),
            legacy_credential: None,
        };
        let mut buf = Vec::new();
        original.write_to(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        let parsed = DeviceIdentity::parse(&text).unwrap();
        assert_eq!(original, parsed);
    }

    #[test]
    fn multibyte_text_in_a_hex_field_is_an_error() {
        let text = "rid=1001\nvip=26.43.60.77\nservidor=203.0.113.4\nnome=x\n\
                    companion=fdfd000000000000000000001a2b3c4d\ncredencial=a\u{e9}b\n";
        assert!(matches!(
            DeviceIdentity::parse(text),
            Err(DeviceIdentityError::InvalidHex(_))
        ));
    }

    #[test]
    fn test_identity_with_legacy_credential() {
        let original = DeviceIdentity {
            rid: 1001,
            vip: [26, 43, 60, 77],
            server: [203, 0, 113, 4],
            name: "Bancada-07".to_string(),
            companion: [
                0xfd, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x1a, 0x2b, 0x3c, 0x4d,
            ],
            credential: vec![1, 2, 3, 4, 5, 6],
            legacy_credential: Some(vec![7, 8, 9]),
        };
        let mut buf = Vec::new();
        original.write_to(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        let parsed = DeviceIdentity::parse(&text).unwrap();
        assert_eq!(original, parsed);
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
