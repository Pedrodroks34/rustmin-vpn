#![no_main]
//! Production handshake message decoders of both roles, reached in protocol order.
use libfuzzer_sys::fuzz_target;
use rustmin_vpn::session::secure_session::{ShClient, ShServer};

const PASSWORD: &[u8] = b"fuzz-only-value";
const SECRET: [u8; 64] = [0x35; 64];
const SALT: [u8; 16] = [0x17; 16];

fn split(data: &[u8]) -> (&[u8], &[u8]) {
    let [len, rest @ ..] = data else {
        return (&[], &[]);
    };
    rest.split_at((*len as usize * 2).min(rest.len()))
}

fuzz_target!(|data: &[u8]| {
    let [mode, rest @ ..] = data else { return };
    let (first, rest) = split(rest);
    let (second, third) = split(rest);
    let mut out = vec![0u8; 4096];
    let mut hello = [0u8; 20];
    let mut client = ShClient::new(9, PASSWORD, &SECRET).unwrap();
    client.hello(&mut hello);
    let mut server = ShServer::new(&SECRET).unwrap();

    if mode & 1 == 0 {
        if mode & 2 == 0 {
            server.hello(&hello).unwrap();
        } else if server.hello(first).is_err() {
            return;
        }
        server.offer_password(PASSWORD, &SALT, &mut out).unwrap();
        if server.public(second, &mut out).is_ok() {
            assert!(server.finish(third, &mut out).is_err(), "unproven peer accepted");
        }
        return;
    }
    server.hello(&hello).unwrap();
    let n = server.offer_password(PASSWORD, &SALT, &mut out).unwrap();
    let group = out[..n].to_vec();
    let accepted = if mode & 2 == 0 {
        client.group(&group, &mut out).is_ok()
    } else {
        client.group(first, &mut out).is_ok()
    };
    if accepted && client.public(second, &mut out).is_ok() {
        assert!(client.finish(third).is_err(), "unproven server accepted");
    }
});
