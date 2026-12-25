use rustmin_vpn::peer::channel::{
    mac_for_vip, HandshakeSide, PeerChannel, PeerMessage, PeerRandomDraw, MAX_RECORD_LEN,
};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::protocol::framing::FrameParser;
use rustmin_vpn::protocol::tlv::{TlvMessage, TlvTag};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

const RIDS: [u64; 2] = [980_001, 980_002];
const VIPS: [[u8; 4]; 2] = [[26, 8, 0, 1], [26, 8, 0, 2]];

fn side(own: usize) -> HandshakeSide {
    HandshakeSide {
        own_rid: RIDS[own],
        peer_rid: RIDS[1 - own],
        peer_vip: VIPS[1 - own],
        mac: mac_for_vip(VIPS[own]),
        secret: PeerSecret::new(b"synthetic-end-to-end".to_vec()).unwrap(),
    }
}

type Channel<W> = PeerChannel<TcpStream, W>;

/// An authenticated pair over loopback TCP. `wrap` stands between the opener and its socket.
fn channel_pair<W: Write + Send + 'static>(
    wrap: impl FnOnce(TcpStream) -> W,
) -> (Channel<W>, Channel<TcpStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let opener = TcpStream::connect(listener.local_addr().unwrap()).expect("connect");
    let (acceptor, _) = listener.accept().expect("accept");
    let writer = wrap(opener.try_clone().unwrap());
    let buffer = || vec![0u8; MAX_RECORD_LEN];
    let opened = std::thread::spawn(move || {
        let draw = PeerRandomDraw::generate().unwrap();
        PeerChannel::open(opener, writer, buffer(), buffer(), &side(0), &draw)
    });
    let accepted = PeerChannel::accept(
        acceptor.try_clone().unwrap(),
        acceptor,
        buffer(),
        buffer(),
        &side(1),
        &PeerRandomDraw::generate().unwrap(),
    )
    .expect("accepted channel");
    let opened = opened.join().unwrap().expect("opened channel");
    (opened, accepted)
}

fn receive_frames<R: Read, W: Write>(channel: &mut PeerChannel<R, W>) -> Vec<Vec<u8>> {
    match channel.receive().expect("readable record") {
        Some(PeerMessage::Frames(frames)) => frames,
        other => panic!("expected frames, got {other:?}"),
    }
}

#[test]
fn test_e2e_ethernet_pipeline() {
    let (mut opener, mut acceptor) = channel_pair(|stream| stream);

    let arp_ethernet_frame: Vec<u8> = vec![
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x15, 0x5d, 0x12, 0x34, 0x56, 0x08, 0x06, 0x00,
        0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, 0x00, 0x15, 0x5d, 0x12, 0x34, 0x56, 0x1a, 0x1b,
        0x1c, 0x1d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1a, 0x1b, 0x1c, 0xfe, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    opener.send_frame(&arp_ethernet_frame).expect("frame sent");
    assert_eq!(receive_frames(&mut acceptor), [arp_ethernet_frame]);

    let ip_packet = vec![
        0x00, 0x15, 0x5d, 0x12, 0x34, 0x56, 0x00, 0x15, 0x5d, 0x99, 0x88, 0x77, 0x08, 0x00, 0x45,
        0x00, 0x00, 0x54, 0x12, 0x34, 0x40, 0x00, 0x40, 0x01, 0x00, 0x00, 0x1a, 0x1b, 0x1c, 0xfe,
        0x1a, 0x1b, 0x1c, 0x1d,
    ];

    acceptor.send_frame(&ip_packet).expect("frame sent");
    assert_eq!(receive_frames(&mut opener), [ip_packet]);
}

/// Changes one bit of the first record written after `armed` is set.
struct FlipOnce {
    inner: TcpStream,
    armed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Write for FlipOnce {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut buf = buf.to_vec();
        // The 4-byte length goes first in a write of its own; the record follows.
        if buf.len() > 10 && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            buf[10] ^= 0x01;
        }
        self.inner.write_all(&buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// The receiver takes nothing after a damaged record, not even a record that is intact.
#[test]
fn test_e2e_crypto_tampering_resilience() {
    let armed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flip = armed.clone();
    let (mut opener, mut acceptor) = channel_pair(move |inner| FlipOnce { inner, armed: flip });
    let frame = b"Ethernet frame that is changed on its way";

    opener.send_frame(frame).unwrap();
    assert_eq!(receive_frames(&mut acceptor), [frame]);

    armed.store(true, std::sync::atomic::Ordering::SeqCst);
    opener.send_frame(frame).unwrap();
    opener.send_frame(frame).unwrap();
    acceptor
        .receive()
        .expect_err("Tampered ciphertext must be rejected by integrity verification");
    acceptor.receive().expect_err("the channel ended");
    acceptor
        .send_frame(frame)
        .expect_err("the channel ended in both directions");
}

#[tokio::test]
async fn test_e2e_real_captured_packet_686_validation() {
    let pcap_hex = "0000012000000004010001df00000001000000040100032b0000000200000100090001ca705f461c05ec79e7a71b736ceacefb245c31906b29a6d686397b5efc8eaba571884ad7615dbf80ccefd5bdc26a33c22c2f77930a555dec9fd8398550f258edbb876e3832bae01d6db3e88095a91662c95b9e0c282e603682471a46a0c68c37f9204364b580468995edaea45d77bc591f3fd288b74162fd5d282bcf87dafbce10865f8afa57ef60abfd407d2c300435fb576960afc30b86fb4688e20dbc9f4f8bd30b130f9957ddd52603bdda9983ec8867caee864b055649df6532b7400b76bbf8f93789bbb4c785d07768db835241d990b8b40c2ec91d369faa0997e768183d75252b7a35937b63842631e860dafbb19036d38b67d5da90df92283ecc7add65";
    let raw: Vec<u8> = (0..pcap_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&pcap_hex[i..i + 2], 16).unwrap())
        .collect();

    let mut parser = FrameParser::new();
    let frames = parser.feed(&raw).expect("parser de frame");
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].payload.len(), 288);

    let tlv = TlvMessage::parse(&frames[0].payload).expect("parser TLV");
    assert_eq!(tlv.records.len(), 3);
    assert_eq!(tlv.get_u32(TlvTag::TAG_SESSION_TOKEN), Some(1));
    assert_eq!(tlv.get_u32(TlvTag::TAG_PEER_STATUS), Some(2));

    let rsa_pub = tlv
        .get_buffer(TlvTag::TAG_RSA_PUBLIC_KEY)
        .expect("rsa pub key");
    assert_eq!(rsa_pub.len(), 256);

    let reserialized = tlv.to_bytes();
    assert_eq!(reserialized, frames[0].payload);
}
