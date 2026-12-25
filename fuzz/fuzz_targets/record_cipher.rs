#![no_main]
//! Record opening on arbitrary and on damaged ciphertext, the seal/open round trip, and the
//! rule that a channel does nothing more after an error.
use libfuzzer_sys::fuzz_target;
use rustmin_vpn::crypto::record_cipher::{sealed_len, ChannelCipher, Error, RecordCipher};

const KEY: [u8; 32] = [0x42; 32];

fuzz_target!(|data: &[u8]| {
    let [at, flip, plain @ ..] = data else { return };
    let mut raw = plain.to_vec();
    if let Ok(opened) = RecordCipher::init(&KEY).open(&mut raw) {
        assert!(!opened.is_empty() && opened.len() < plain.len());
    }
    if plain.is_empty() {
        return;
    }
    let mut out = vec![0u8; sealed_len(plain.len())];
    let sealed = RecordCipher::init(&KEY).seal(plain, &mut out).unwrap().to_vec();
    let mut whole = sealed.clone();
    assert_eq!(RecordCipher::init(&KEY).open(&mut whole).unwrap(), plain);
    let mut damaged = sealed.clone();
    let index = *at as usize * damaged.len() / 256;
    damaged[index] ^= flip;
    let mut channel = ChannelCipher::new(&KEY);
    if channel.open(&mut damaged).is_err() {
        let mut next = sealed;
        assert!(channel.has_ended());
        assert_eq!(channel.open(&mut next).unwrap_err(), Error::Ended);
        assert_eq!(channel.seal_in_place(&mut out, 1).unwrap_err(), Error::Ended);
    }
});
