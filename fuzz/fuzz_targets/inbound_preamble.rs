#![no_main]
//! First bytes of an accepted stream. Unless the preamble was consumed as valid, the caller must
//! read back exactly what arrived.
use libfuzzer_sys::fuzz_target;
use rustmin_vpn::peer::direct_tcp::{accept_optional_preamble, Preamble, PreambleSeen};
use std::io::Read;
use std::time::Duration;

struct Chunks<'a> {
    data: &'a [u8],
    step: usize,
}

impl Read for Chunks<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.data.len().min(self.step).min(buf.len());
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

fuzz_target!(|data: &[u8]| {
    let [control, body @ ..] = data else { return };
    let (rid, cid) = (5001u64, 77u64);
    let mut input = Vec::new();
    if control & 1 == 1 {
        input = Preamble { rid, cid, sid: 3 }.to_bytes().to_vec();
        if control & 2 == 2 {
            let at = (*control >> 2) as usize % input.len();
            input[at] ^= 1;
        }
    }
    input.extend_from_slice(body);
    let source = Chunks { data: &input, step: 1 + (*control >> 5) as usize };
    let Ok((mut reader, seen)) =
        accept_optional_preamble(source, &mut std::io::sink(), rid, cid, Duration::from_secs(5))
    else {
        return;
    };
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).unwrap();
    if matches!(seen, PreambleSeen::Valid) {
        assert_eq!(rest, input[24..]);
    } else {
        assert_eq!(rest, input);
    }
});
