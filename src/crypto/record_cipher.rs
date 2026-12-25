//! Record format of the control and peer channels: AES-256-CBC, `0xcc` padding, an 8-byte
//! checksum and the padding length in the last byte.
//!
//! The checksum has no key. It finds damaged records; it is not a MAC and it does not
//! authenticate the sender. The format is fixed by the official client.

use crate::crypto::md4::md4;
use openssl::cipher::Cipher;
use openssl::cipher_ctx::CipherCtx;
use openssl::error::ErrorStack;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const KEY_SIZE: usize = 32;
pub const BLOCK_SIZE: usize = 16;
pub const TRAILER_SIZE: usize = 8;
pub const MIN_PAD: usize = 9;
pub const MAX_PAD: usize = 24;
pub const PAD_BYTE: u8 = 0xcc;
pub const MAX_HANDSHAKE_FRAME: usize = 65536;
pub const MAX_FRAME: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Error {
    #[error("invalid record length")]
    BadLength,
    #[error("invalid record padding")]
    BadPadding,
    #[error("record checksum mismatch")]
    BadTrailer,
    #[error("cipher library failure")]
    Library,
    #[error("the channel ended after an earlier error")]
    Ended,
}

impl From<ErrorStack> for Error {
    fn from(_: ErrorStack) -> Self {
        Self::Library
    }
}

fn checksum_64(data: &[u8]) -> u64 {
    let mut sum: u64 = 0;
    let (chunks, remainder) = data.as_chunks::<8>();
    for chunk in chunks {
        sum = sum.wrapping_add(u64::from_le_bytes(*chunk));
    }
    if !remainder.is_empty() {
        let mut tail = [0u8; 8];
        tail[..remainder.len()].copy_from_slice(remainder);
        sum = sum.wrapping_add(u64::from_le_bytes(tail));
    }
    sum
}

fn trailer(region: &[u8]) -> [u8; TRAILER_SIZE] {
    let digest = md4(&checksum_64(region).to_le_bytes());
    let mut out = [0u8; TRAILER_SIZE];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = digest[i].wrapping_add(digest[i + TRAILER_SIZE]);
    }
    out
}

pub fn sealed_len(len: usize) -> usize {
    (len + MAX_PAD) / BLOCK_SIZE * BLOCK_SIZE
}

/// Runs AES-256-CBC over whole blocks. `out` needs one spare block, as the library demands.
fn cbc(
    encrypt: bool,
    key: &[u8; KEY_SIZE],
    iv: &[u8; BLOCK_SIZE],
    input: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let mut ctx = CipherCtx::new()?;
    let cipher = Cipher::aes_256_cbc();
    if encrypt {
        ctx.encrypt_init(Some(cipher), Some(key), Some(iv))?;
    } else {
        ctx.decrypt_init(Some(cipher), Some(key), Some(iv))?;
    }
    ctx.set_padding(false);
    let written = ctx.cipher_update(input, Some(&mut *out))?;
    if written != input.len() || ctx.cipher_final(&mut out[written..])? != 0 {
        return Err(Error::Library);
    }
    Ok(())
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct Secrets {
    enc_iv: [u8; BLOCK_SIZE],
    dec_iv: [u8; BLOCK_SIZE],
    enc_key: [u8; KEY_SIZE],
    dec_key: [u8; KEY_SIZE],
}

/// The keys are wiped on drop. They stay behind one allocation, so moving the cipher does not
/// leave copies of them on the stack.
pub struct RecordCipher(Box<Secrets>);

impl RecordCipher {
    pub fn init(key: &[u8; KEY_SIZE]) -> Self {
        let mut cipher = Self(Box::new(Secrets {
            enc_iv: [0u8; BLOCK_SIZE],
            dec_iv: [0u8; BLOCK_SIZE],
            enc_key: [0u8; KEY_SIZE],
            dec_key: [0u8; KEY_SIZE],
        }));
        cipher.rekey(key);
        cipher
    }

    /// Replaces both keys and keeps the IVs: the next record stays chained to the last one.
    pub fn rekey(&mut self, key: &[u8; KEY_SIZE]) {
        self.0.enc_key.copy_from_slice(key);
        self.0.dec_key.copy_from_slice(key);
    }

    /// Seals the first `len` bytes of `buf`, which must have room for `sealed_len(len)`.
    pub fn seal_in_place<'a>(
        &mut self,
        buf: &'a mut [u8],
        len: usize,
    ) -> Result<&'a mut [u8], Error> {
        if len == 0 || len > MAX_FRAME - MAX_PAD {
            return Err(Error::BadLength);
        }
        let total = sealed_len(len);
        let record = buf.get_mut(..total).ok_or(Error::BadLength)?;
        let region = total - TRAILER_SIZE - 1;
        record[len..region].fill(PAD_BYTE);
        let check = trailer(&record[..region]);
        record[region..total - 1].copy_from_slice(&check);
        record[total - 1] = (total - len) as u8;

        let mut sealed = vec![0u8; total + BLOCK_SIZE];
        cbc(true, &self.0.enc_key, &self.0.enc_iv, record, &mut sealed)?;
        record.copy_from_slice(&sealed[..total]);
        self.0.enc_iv.copy_from_slice(&record[total - BLOCK_SIZE..]);
        Ok(record)
    }

    pub fn seal<'a>(&mut self, plain: &[u8], out: &'a mut [u8]) -> Result<&'a mut [u8], Error> {
        out.get_mut(..plain.len())
            .ok_or(Error::BadLength)?
            .copy_from_slice(plain);
        self.seal_in_place(out, plain.len())
    }

    /// Opens a record in place. The IV follows the received record even when the record is
    /// rejected; a live channel uses `ChannelCipher`, which ends at the first error.
    pub fn open<'a>(&mut self, record: &'a mut [u8]) -> Result<&'a mut [u8], Error> {
        let total = record.len();
        if total < BLOCK_SIZE || !total.is_multiple_of(BLOCK_SIZE) || total > MAX_FRAME {
            return Err(Error::BadLength);
        }
        let mut plain = Zeroizing::new(vec![0u8; total + BLOCK_SIZE]);
        cbc(false, &self.0.dec_key, &self.0.dec_iv, record, &mut plain)?;
        self.0.dec_iv.copy_from_slice(&record[total - BLOCK_SIZE..]);
        record.copy_from_slice(&plain[..total]);

        let pad = usize::from(record[total - 1]);
        if !(MIN_PAD..=MAX_PAD).contains(&pad) || pad >= total {
            return Err(Error::BadPadding);
        }
        let region = total - TRAILER_SIZE - 1;
        if trailer(&record[..region]) != record[region..total - 1] {
            return Err(Error::BadTrailer);
        }
        Ok(&mut record[..total - pad])
    }

    pub fn iv_enc(&self) -> &[u8; BLOCK_SIZE] {
        &self.0.enc_iv
    }

    pub fn iv_dec(&self) -> &[u8; BLOCK_SIZE] {
        &self.0.dec_iv
    }
}

/// The cipher of a live channel. The first error ends it: the keys are wiped and every later
/// call fails, so nothing is sent or delivered after a record that could not be trusted.
pub struct ChannelCipher(Option<RecordCipher>);

impl ChannelCipher {
    pub fn new(key: &[u8; KEY_SIZE]) -> Self {
        Self(Some(RecordCipher::init(key)))
    }

    pub fn end(&mut self) {
        self.0 = None;
    }

    pub fn has_ended(&self) -> bool {
        self.0.is_none()
    }

    pub fn rekey(&mut self, key: &[u8; KEY_SIZE]) -> Result<(), Error> {
        self.0.as_mut().ok_or(Error::Ended)?.rekey(key);
        Ok(())
    }

    pub fn seal_in_place<'a>(
        &mut self,
        buf: &'a mut [u8],
        len: usize,
    ) -> Result<&'a mut [u8], Error> {
        let result = self.0.as_mut().ok_or(Error::Ended)?.seal_in_place(buf, len);
        if result.is_err() {
            self.end();
        }
        result
    }

    pub fn open<'a>(&mut self, record: &'a mut [u8]) -> Result<&'a mut [u8], Error> {
        let result = self.0.as_mut().ok_or(Error::Ended)?.open(record);
        if result.is_err() {
            self.end();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn sealed(cipher: &mut RecordCipher, plain: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; sealed_len(plain.len())];
        cipher.seal(plain, &mut buf).unwrap().to_vec()
    }

    /// Encrypts blocks that the test built by hand, without the padding step of `seal`.
    fn encrypt_raw(cipher: &RecordCipher, blocks: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; blocks.len() + BLOCK_SIZE];
        cbc(true, &cipher.0.enc_key, &cipher.0.enc_iv, blocks, &mut out).unwrap();
        out.truncate(blocks.len());
        out
    }

    fn decrypt_raw(cipher: &RecordCipher, record: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; record.len() + BLOCK_SIZE];
        cbc(false, &cipher.0.dec_key, &cipher.0.dec_iv, record, &mut out).unwrap();
        out.truncate(record.len());
        out
    }

    const V2_KEY: [u8; 32] = [
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae,
        0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd,
        0xbe, 0xbf,
    ];

    #[test]
    fn checksum_is_little_endian() {
        assert_eq!(checksum_64(&[1, 0, 0, 0, 0, 0, 0, 0]), 1);
        assert_eq!(checksum_64(&[0, 1, 0, 0, 0, 0, 0, 0]), 256);
    }

    #[test]
    fn trailer_edge_cases() {
        let t = trailer(&[0xffu8; 24]);
        assert_eq!(t.to_vec(), hex("88d8c169cb3cb981"));
        let t = trailer(&[1, 2, 3]);
        assert_eq!(t.to_vec(), hex("5bd314473b227751"));
    }

    #[test]
    fn chained_records_roundtrip() {
        let cases = [
            (b"Ol\xc3\xa1, canal! registro #1 do vetor A" as &[u8],
             hex("b576d5018545043f4fab0aa3b322c5e0a283746686f9a732030b9fe33d90bfda883108135ab1d09572c34c2eab0cd289"),
             hex("883108135ab1d09572c34c2eab0cd289")),
            (&[0u8,1,2,3,4,5,6] as &[u8],
             hex("680f859df74041a66a59fde7f5fa9abf"),
             hex("680f859df74041a66a59fde7f5fa9abf")),
            (&[b'Q'; 23] as &[u8],
             hex("425ed04e2ecf764e20249b16ada59fef49fca75b3c20faa723b8b5b389fde446"),
             hex("49fca75b3c20faa723b8b5b389fde446")),
        ];
        let mut tx = RecordCipher::init(&V2_KEY);
        let mut rx = RecordCipher::init(&V2_KEY);
        let mut buf = [0u8; 64];
        for (plain, sealed, iv) in cases {
            let s = tx.seal(plain, &mut buf).unwrap();
            assert_eq!(s, sealed.as_slice());
            assert_eq!(tx.iv_enc(), iv.as_slice());
            let mut rx_buf = s.to_vec();
            let p = rx.open(&mut rx_buf).unwrap();
            assert_eq!(p, plain);
            assert_eq!(rx.iv_dec(), iv.as_slice());
        }
    }

    #[test]
    fn padding_bounds_and_alignment() {
        for len in 1..=128usize {
            let plain = vec![0x42u8; len];
            let key = RecordCipher::init(&V2_KEY);
            let record = sealed(&mut RecordCipher::init(&V2_KEY), &plain);
            assert_eq!(record.len(), sealed_len(len));
            assert!(record.len().is_multiple_of(BLOCK_SIZE));
            let blocks = decrypt_raw(&key, &record);
            let pad = usize::from(blocks[blocks.len() - 1]);
            assert!((MIN_PAD..=MAX_PAD).contains(&pad));
            assert_eq!(blocks.len() - pad, len);
            assert_eq!(&blocks[..len], plain);
            assert!(blocks[len..blocks.len() - 9].iter().all(|b| *b == PAD_BYTE));
        }
    }

    #[test]
    fn damaged_padding_checksum_and_length_byte_are_rejected() {
        let clean = decrypt_raw(
            &RecordCipher::init(&V2_KEY),
            &sealed(&mut RecordCipher::init(&V2_KEY), b"Hello, Radmin VPN"),
        );
        let last = clean.len() - 1;
        let pad = usize::from(clean[last]);
        assert!(
            pad > 9,
            "the sample must have padding bytes before the checksum"
        );
        let cases = [
            (clean.len() - pad, 0xaa, Error::BadTrailer),
            (last - 4, clean[last - 4] ^ 0xff, Error::BadTrailer),
            (last, 5, Error::BadPadding),
            (last, 8, Error::BadPadding),
            (last, 25, Error::BadPadding),
            (last, 30, Error::BadPadding),
        ];
        for (at, value, expected) in cases {
            let mut blocks = clean.clone();
            blocks[at] = value;
            let mut record = encrypt_raw(&RecordCipher::init(&V2_KEY), &blocks);
            assert_eq!(
                RecordCipher::init(&V2_KEY).open(&mut record),
                Err(expected),
                "byte {at} set to {value}"
            );
        }
    }

    #[test]
    fn padding_that_covers_the_whole_record_is_rejected() {
        let mut block = [PAD_BYTE; BLOCK_SIZE];
        let check = trailer(&block[..7]);
        block[7..15].copy_from_slice(&check);
        block[15] = 16;
        let mut record = encrypt_raw(&RecordCipher::init(&V2_KEY), &block);
        assert_eq!(
            RecordCipher::init(&V2_KEY).open(&mut record),
            Err(Error::BadPadding)
        );
    }

    #[test]
    fn plaintext_that_ends_like_padding_survives() {
        let plain = [0x11, 0x22, 0x33, 0xcc, 0xcc, 0xcc, 0xcc];
        let mut record = sealed(&mut RecordCipher::init(&V2_KEY), &plain);
        assert_eq!(
            RecordCipher::init(&V2_KEY).open(&mut record).unwrap(),
            &plain
        );
    }

    #[test]
    fn records_out_of_order_are_rejected() {
        let mut tx = RecordCipher::init(&V2_KEY);
        let mut rx = RecordCipher::init(&V2_KEY);
        for i in 0..10 {
            let plain = format!("record number {i}").into_bytes();
            let mut record = sealed(&mut tx, &plain);
            assert_eq!(rx.open(&mut record).unwrap(), plain);
        }
        let _skipped = sealed(&mut tx, b"first");
        let mut second = sealed(&mut tx, b"second");
        assert!(rx.open(&mut second).is_err());
    }

    #[test]
    fn both_directions_keep_their_own_iv() {
        let mut a = RecordCipher::init(&V2_KEY);
        let mut b = RecordCipher::init(&V2_KEY);
        let mut a1 = sealed(&mut a, b"A to B, record 1");
        let mut a2 = sealed(&mut a, b"A to B, record 2");
        assert_eq!(a.iv_dec(), &[0u8; 16]);
        assert_ne!(a.iv_enc(), &[0u8; 16]);
        let mut b1 = sealed(&mut b, b"B to A, record 1");
        assert_eq!(b.iv_dec(), &[0u8; 16]);

        assert_eq!(b.open(&mut a1).unwrap(), b"A to B, record 1");
        assert_eq!(b.open(&mut a2).unwrap(), b"A to B, record 2");
        assert_eq!(b.iv_dec(), a.iv_enc());
        assert_eq!(a.open(&mut b1).unwrap(), b"B to A, record 1");
        assert_eq!(a.iv_dec(), b.iv_enc());
    }

    #[test]
    fn adulterated_record_fails_iv_advances() {
        let mut tx = RecordCipher::init(&V2_KEY);
        let mut rx = RecordCipher::init(&V2_KEY);
        for p in [&b"one"[..], b"two", b"three"] {
            assert_eq!(rx.open(&mut sealed(&mut tx, p)).unwrap(), p);
        }
        let mut damaged = sealed(&mut tx, b"fourth record, tampered");
        let last = damaged[damaged.len() - 16..].to_vec();
        damaged[0] ^= 1;
        assert!(rx.open(&mut damaged).is_err());
        assert_eq!(rx.iv_dec(), last.as_slice());
        assert_eq!(
            rx.open(&mut sealed(&mut tx, b"fifth, intact")).unwrap(),
            b"fifth, intact"
        );
    }

    #[test]
    fn damage_in_the_last_block_also_breaks_the_next_record() {
        let mut tx = RecordCipher::init(&V2_KEY);
        let mut rx = RecordCipher::init(&V2_KEY);
        let mut first = sealed(&mut tx, &[0xa0u8; 60]);
        let mut second = sealed(&mut tx, &[0xb0u8; 60]);
        *first.last_mut().unwrap() ^= 0xff;
        assert!(rx.open(&mut first).is_err());
        assert!(rx.open(&mut second).is_err());
    }

    /// Detection of damage only: the checksum has no key, so this is no proof against a sender
    /// who knows the plaintext.
    #[test]
    fn every_single_bit_flip_is_detected() {
        let record = sealed(&mut RecordCipher::init(&V2_KEY), &[0x5au8; 100]);
        for bit in 0..record.len() * 8 {
            let mut damaged = record.clone();
            damaged[bit / 8] ^= 1 << (bit % 8);
            assert!(
                RecordCipher::init(&V2_KEY).open(&mut damaged).is_err(),
                "bit {bit}"
            );
        }
    }

    #[test]
    fn rekey_swaps_keys_keeps_ivs() {
        let old = [0x11u8; 32];
        let new = [0x22u8; 32];
        let mut tx = RecordCipher::init(&old);
        let mut rx = RecordCipher::init(&old);
        assert!(rx.open(&mut sealed(&mut tx, b"before the rekey")).is_ok());
        let (enc, dec) = (*tx.iv_enc(), *rx.iv_dec());
        tx.rekey(&new);
        rx.rekey(&new);
        assert_eq!(tx.iv_enc(), &enc);
        assert_eq!(rx.iv_dec(), &dec);

        let after = sealed(&mut tx, b"after the rekey");
        assert_eq!(rx.open(&mut after.clone()).unwrap(), b"after the rekey");
        assert!(
            RecordCipher::init(&new).open(&mut after.clone()).is_err(),
            "the record after a rekey is chained to the one before it"
        );
    }

    #[test]
    fn invalid_sizes() {
        for size in [0usize, 1, 4, 8, 15, 17, 24, 31, 33, 47] {
            assert_eq!(
                RecordCipher::init(&V2_KEY).open(&mut vec![0u8; size]),
                Err(Error::BadLength)
            );
        }
        assert_eq!(
            RecordCipher::init(&V2_KEY).open(&mut vec![0u8; MAX_FRAME + BLOCK_SIZE]),
            Err(Error::BadLength)
        );
        assert_eq!(sealed_len(1), 16);
        assert_eq!(sealed_len(7), 16);
        assert_eq!(sealed_len(8), 32);
    }

    #[test]
    fn a_plaintext_without_room_or_out_of_range_is_an_error() {
        let mut cipher = RecordCipher::init(&V2_KEY);
        let mut buf = vec![0u8; 31];
        assert_eq!(cipher.seal_in_place(&mut buf, 0), Err(Error::BadLength));
        assert_eq!(cipher.seal_in_place(&mut buf, 8), Err(Error::BadLength));
        assert_eq!(cipher.seal(&[0u8; 32], &mut buf), Err(Error::BadLength));
        let mut large = vec![0u8; MAX_FRAME + BLOCK_SIZE];
        assert_eq!(
            cipher.seal_in_place(&mut large, MAX_FRAME - MAX_PAD + 1),
            Err(Error::BadLength)
        );
        assert_eq!(
            cipher.iv_enc(),
            &[0u8; 16],
            "a refused plaintext seals nothing"
        );
    }

    #[test]
    fn large_records_roundtrip() {
        for len in [240usize, 256, 512, 1400, 4096, 65527, MAX_FRAME - MAX_PAD] {
            let payload = vec![0x5au8; len];
            let mut record = sealed(&mut RecordCipher::init(&V2_KEY), &payload);
            assert_eq!(record.len(), sealed_len(len));
            let mut rx = RecordCipher::init(&V2_KEY);
            assert_eq!(rx.open(&mut record).unwrap(), &payload[..]);
        }
    }

    #[test]
    fn pad_width_does_not_truncate_for_large_records() {
        let mut blocks = vec![0u8; 256];
        blocks[255] = 16;
        let mut record = encrypt_raw(&RecordCipher::init(&V2_KEY), &blocks);
        assert_eq!(
            RecordCipher::init(&V2_KEY).open(&mut record),
            Err(Error::BadTrailer)
        );
    }

    #[test]
    fn secrets_are_wiped() {
        fn wiped_on_drop<T: ZeroizeOnDrop>(_: &T) {}
        let mut cipher = RecordCipher::init(&V2_KEY);
        sealed(&mut cipher, b"moves the IV");
        wiped_on_drop(&*cipher.0);
        cipher.0.zeroize();
        assert_eq!(cipher.0.enc_key, [0u8; 32]);
        assert_eq!(cipher.0.dec_key, [0u8; 32]);
        assert_eq!(cipher.0.enc_iv, [0u8; 16]);
        assert_eq!(cipher.0.dec_iv, [0u8; 16]);
    }

    #[test]
    fn the_first_error_ends_a_channel_in_both_directions() {
        let mut tx = RecordCipher::init(&V2_KEY);
        let mut channel = ChannelCipher::new(&V2_KEY);
        let mut buf = [0u8; 64];
        assert_eq!(
            channel.open(&mut sealed(&mut tx, b"good")).unwrap(),
            b"good"
        );

        let mut damaged = sealed(&mut tx, b"damaged record");
        damaged[0] ^= 1;
        assert!(channel.open(&mut damaged).is_err());
        assert!(channel.has_ended());
        assert_eq!(
            channel.open(&mut sealed(&mut tx, b"intact")),
            Err(Error::Ended),
            "nothing may be delivered after a bad record"
        );
        assert_eq!(channel.seal_in_place(&mut buf, 4), Err(Error::Ended));
        assert_eq!(channel.rekey(&V2_KEY), Err(Error::Ended));

        let mut channel = ChannelCipher::new(&V2_KEY);
        assert_eq!(channel.seal_in_place(&mut buf, 0), Err(Error::BadLength));
        assert_eq!(channel.seal_in_place(&mut buf, 4), Err(Error::Ended));
    }
}
