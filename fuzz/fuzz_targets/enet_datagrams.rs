#![no_main]
use libfuzzer_sys::fuzz_target;
use rustmin_vpn::peer::direct_tcp::crc32_msb_first;
use rustmin_vpn::transport::enet_channel::{EnetConnection, EnetOptions, EnetRole};
use tokio::net::UdpSocket;

thread_local! {
    static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
}

/// Input: role byte, then datagrams prefixed by a big-endian u16 length. The checksum is fixed up
/// so that mutations reach the command layer; the top length bit keeps the original checksum.
fuzz_target!(|data: &[u8]| {
    let Some((&role, mut rest)) = data.split_first() else {
        return;
    };
    RUNTIME.with(|runtime| {
        runtime.block_on(async {
            let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            local.connect(remote.local_addr().unwrap()).await.unwrap();
            let role = if role & 1 == 0 { EnetRole::Server } else { EnetRole::Connector };
            let mut connection = EnetConnection::prepare(local, role, EnetOptions::default());
            if connection.start(role).await.is_err() {
                return;
            }
            while let [a, b, tail @ ..] = rest {
                let header = u16::from_be_bytes([*a, *b]);
                let len = usize::from(header & 0x7fff).min(tail.len());
                let mut datagram = tail[..len].to_vec();
                rest = &tail[len..];
                if header & 0x8000 == 0 && datagram.len() >= 8 {
                    datagram[..4].fill(0);
                    let crc = crc32_msb_first(&datagram);
                    datagram[..4].copy_from_slice(&crc.to_be_bytes());
                }
                if connection.process_datagram(&datagram).await.is_err() {
                    return;
                }
            }
        })
    });
});
