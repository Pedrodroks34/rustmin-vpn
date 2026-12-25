//! Identity and password verifier of a private network, for the SH handshake.

use crate::session::secure_session::password_verifier;
use anyhow::Result;
use crc::{Crc, CRC_64_WE};

pub const VERIFIER_SALT_LENGTH: usize = 32;
pub const MAX_VERIFIER_BLOB: usize = 4 + VERIFIER_SALT_LENGTH + 192;

/// networkId: CRC-64/WE over the little-endian UTF-16 code units of the name.
pub fn network_id(name: &str) -> Result<u64, std::string::FromUtf16Error> {
    let crc = Crc::<u64>::new(&CRC_64_WE);
    let mut digest = crc.digest();
    for c in name.encode_utf16() {
        digest.update(&c.to_le_bytes());
    }
    Ok(digest.finalize())
}

/// Verifier blob of a private network (§9.3).
/// `password` must be the UTF-8 password bytes followed by 0x00.
pub fn verifier_blob(
    id: u64,
    password: &[u8],
    salt: &[u8; VERIFIER_SALT_LENGTH],
    out: &mut [u8; MAX_VERIFIER_BLOB],
) -> Result<usize> {
    let verifier = password_verifier(id, password, salt)?;
    let (header, value) = out.split_at_mut(4 + VERIFIER_SALT_LENGTH);
    header[..4].copy_from_slice(&(VERIFIER_SALT_LENGTH as u32).to_le_bytes());
    header[4..].copy_from_slice(salt);
    // The verifier is smaller than the 192-byte modulus.
    value
        .get_mut(..verifier.len())
        .ok_or_else(|| anyhow::anyhow!("verifier longer than the group"))?
        .copy_from_slice(&verifier);
    Ok(4 + VERIFIER_SALT_LENGTH + verifier.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn network_id_and_verifier_blob_match_the_fixed_vector() {
        let name = "lan-party-2026";
        let password = b"abcdef\x00";
        let salt: [u8; VERIFIER_SALT_LENGTH] =
            hex("f602216dad5bfe08f3374b9c0ccd3b0b9657b85111f6ad8ec52a2984abaafd7c")
                .try_into()
                .unwrap();

        assert_eq!(network_id(name).unwrap(), 0xf1af08fe8fe3503f);

        let mut out = [0u8; MAX_VERIFIER_BLOB];
        let len = verifier_blob(0xf1af08fe8fe3503f, password, &salt, &mut out).unwrap();
        let expected = hex(
            "20000000f602216dad5bfe08f3374b9c0ccd3b0b9657b85111f6ad8ec52a2984abaafd7c\
             75a996439c83c7d31d18e99c9a9b4319827281247de6a048abdc975994babf48befc9f\
             b63944d3f8c931cf60a1f079ca6f07c75388f5ef06114661ad62f58c5f87f2d3775558\
             fe696a4cf732f81b1b03daadde549da89860a471bc1bb80709d0d587aed50fae16dd5a\
             0e2411c6a30305026ef1548bb7a088b857d1f4d7631aeccfebe0308c58b5362eda68cd\
             793eb522a8b7d276d0c2eeabdf98216a3e8b1e92300f1026df67165e65fc97c26acf8c\
             9c8d23ba74fb5c7193d33c5337c7270274",
        );
        assert_eq!(len, expected.len());
        assert_eq!(&out[..len], expected.as_slice());
    }
}
