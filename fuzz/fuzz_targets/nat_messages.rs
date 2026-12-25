#![no_main]
use libfuzzer_sys::fuzz_target;
use rustmin_vpn::nat::ues;

fuzz_target!(|data: &[u8]| {
    let _ = ues::parse_request(data);
    if data.len() >= 20 {
        let transaction: ues::TransactionId = data[4..20].try_into().unwrap();
        let _ = ues::parse_response(data, &transaction);
    }
});
