#![no_main]
use libfuzzer_sys::fuzz_target;
use rustmin_vpn::relay::tcp::{check_pairing, Hello, PairingResponse, Ticket};

fuzz_target!(|data: &[u8]| {
    let _ = Ticket::try_from_bytes(data);
    let _ = Hello::from_bytes(data);
    let _ = PairingResponse::from_bytes(data);
    let _ = check_pairing(data);
});
