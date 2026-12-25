#![no_main]
use libfuzzer_sys::fuzz_target;
use rustmin_vpn::daemon::ipc::{IpcCommand, IpcHandshake, IpcResponse};

fuzz_target!(|data: &[u8]| {
    let _ = IpcHandshake::parse(data);
    if let Ok(command) = IpcCommand::deserialize(data) {
        let bytes = command.serialize().unwrap();
        assert_eq!(IpcCommand::deserialize(&bytes).unwrap(), command);
    }
    let _ = IpcResponse::deserialize(data);
    // The same bytes as a JSON body behind a valid header, so that mutations reach the decoder.
    let mut framed = 0x03ecu16.to_le_bytes().to_vec();
    framed.extend_from_slice(&(data.len() as u32).to_le_bytes());
    framed.extend_from_slice(data);
    let _ = IpcCommand::deserialize(&framed);
    let _ = IpcResponse::deserialize(&framed[2..]);
});
