#![no_main]
use libfuzzer_sys::fuzz_target;
use rustmin_vpn::client::identity::DeviceIdentity;
use rustmin_vpn::config::Config;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(identity) = DeviceIdentity::parse(text) {
        let mut out = Vec::new();
        identity.write_to(&mut out).unwrap();
        let _ = DeviceIdentity::parse(std::str::from_utf8(&out).unwrap());
    }
    let _ = toml::from_str::<Config>(text);
});
