use rustmin_vpn::session::secure_session::{
    accept_server, open_client, Authenticator, PrivateKey, PublicKey, SessionRandomDraw,
    ShCredential,
};
use std::net::{TcpListener, TcpStream};

#[test]
fn full_control_session_over_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
    let module = rsa.n().to_vec();
    let private_key = PrivateKey::from_rsa(rsa);

    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let (r, w) = (stream.try_clone().unwrap(), stream);
        let mut secret_b = [0u8; 64];
        openssl::rand::rand_bytes(&mut secret_b).unwrap();
        let mut salt = [0u8; 16];
        openssl::rand::rand_bytes(&mut salt).unwrap();
        let auth = Authenticator {
            secret_bytes: Box::new(|_purpose, id| {
                if id == 7001 {
                    Some(ShCredential::Password(b"harness-test-password".to_vec()))
                } else {
                    None
                }
            }),
        };
        let accepts = accept_server(
            r,
            w,
            vec![0u8; 65536],
            vec![0u8; 65536],
            &private_key,
            &auth,
            &salt,
            &secret_b,
        )
        .expect("accept_server failed");
        assert_eq!(accepts.purpose, 4);
        assert_eq!(accepts.id, 7001);

        let mut s = accepts.session;
        let first = s.receive().expect("receive payload");
        assert_eq!(first, b"control-payload".to_vec());
        s.send(&first).expect("echo");
        let second = s.receive().expect("receive second payload");
        assert_eq!(second, b"second payload".to_vec());
    });

    let the_key = PublicKey::init(&module).unwrap();
    let draw = SessionRandomDraw::new(&the_key).unwrap();
    let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let (r, w) = (stream.try_clone().unwrap(), stream);
    let mut session = open_client(
        r,
        w,
        vec![0u8; 65536],
        vec![0u8; 65536],
        &the_key,
        4,
        7001,
        b"harness-test-password",
        &draw,
    )
    .expect("open_client failed");

    session.send(b"control-payload").expect("send");
    let echo_frame = session.receive().expect("receive echo");
    assert_eq!(echo_frame, b"control-payload".to_vec());
    session.send(b"second payload").expect("send second");

    server.join().unwrap();
}
