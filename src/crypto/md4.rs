//! MD4 for the record checksum and for no other purpose. It is not a secure hash.

pub const DIGEST_LEN: usize = 16;

pub fn md4(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut state = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut offset = 0;
    while data.len() - offset >= 64 {
        compress(&mut state, &data[offset..offset + 64]);
        offset += 64;
    }
    let rest = &data[offset..];
    let mut tail = [0u8; 128];
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    let len = if rest.len() < 56 { 64 } else { 128 };
    let bits = (data.len() as u64).wrapping_mul(8);
    tail[len - 8..len].copy_from_slice(&bits.to_le_bytes());
    compress(&mut state, &tail[..64]);
    if len == 128 {
        compress(&mut state, &tail[64..]);
    }
    let mut out = [0u8; DIGEST_LEN];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn compress(state: &mut [u32; 4], block: &[u8]) {
    let mut x = [0u32; 16];
    for (word, bytes) in x.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];

    for i in 0..16 {
        let f = (b & c) | (!b & d);
        let t = a.wrapping_add(f).wrapping_add(x[i]);
        a = t.rotate_left(SHIFT_1[i % 4]);
        let tmp = a;
        a = d;
        d = c;
        c = b;
        b = tmp;
    }
    for i in 0..16 {
        let g = (b & c) | (b & d) | (c & d);
        let j = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15][i];
        let t = a
            .wrapping_add(g)
            .wrapping_add(x[j])
            .wrapping_add(0x5a827999);
        a = t.rotate_left(SHIFT_2[i % 4]);
        let tmp = a;
        a = d;
        d = c;
        c = b;
        b = tmp;
    }
    for i in 0..16 {
        let h = b ^ c ^ d;
        let j = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15][i];
        let t = a
            .wrapping_add(h)
            .wrapping_add(x[j])
            .wrapping_add(0x6ed9eba1);
        a = t.rotate_left(SHIFT_3[i % 4]);
        let tmp = a;
        a = d;
        d = c;
        c = b;
        b = tmp;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

const SHIFT_1: [u32; 4] = [3, 7, 11, 19];
const SHIFT_2: [u32; 4] = [3, 5, 9, 13];
const SHIFT_3: [u32; 4] = [3, 9, 11, 15];

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> [u8; DIGEST_LEN] {
        let mut out = [0u8; DIGEST_LEN];
        for i in 0..DIGEST_LEN {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn rfc_1320_vectors() {
        assert_eq!(md4(b""), hex("31d6cfe0d16ae931b73c59d7e0c089c0"));
        assert_eq!(md4(b"a"), hex("bde52cb31de33e46245e05fbdbd6fb24"));
        assert_eq!(md4(b"abc"), hex("a448017aaf21d8525fc10ae87aa6729d"));
        assert_eq!(
            md4(b"message digest"),
            hex("d9130a8164549fe818874806e1c7014b")
        );
        assert_eq!(
            md4(b"abcdefghijklmnopqrstuvwxyz"),
            hex("d79e1c308aa5bbcdeea8ed63df412da9")
        );
        assert_eq!(
            md4(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
            hex("043f8582f241db351ce627e153e7f0e4")
        );
        assert_eq!(
            md4(
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
            ),
            hex("e33b4ddc9c38f2199c3e7b164fcc0536")
        );
    }
}
