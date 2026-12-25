//! Fixed vectors of the session handshake: an SRP-6a variant with SHA-1 and a 1536-bit group.
//! One test calculates the proof with plain big-number operations, without the code of the client.

use openssl::bn::{BigNum, BigNumContext};
use openssl::sha::{sha1, Sha1};
use rustmin_vpn::session::secure_session::ShClient;

const GROUP_PRIME: &str = concat!(
    "e634471e75f2d76a0a3f5e252c5a6efb48edad645d31d9ecbc400416e14f5c6c",
    "2ed378602d6eb8e9478b99e6474932393538b4be7177e0e05d3aaed17b5ae87a",
    "a20f3dad37af019518f45b6dde76b2bfdfb140f379cc15383b304b7975b90796",
    "7553cd6fdaf08d68832b603120430a501067d21beb2ce2275a20036a2dc80f1c",
    "9d3ab9221afd5baceda5c2a31077c54fc6f274aaeba17ddd0b5c68f4f8e751a8",
    "90a58648147a82e6f4f532ccdc939a12942799a713500e17dd4f6ff216cd54c7",
);
const GROUP_GENERATOR: u8 = 5;
const MULTIPLIER: &str = "7b12a483fe77c3ed56e5a4dd8e7acc4fe7ec1233";
const SALT: &str = "f602216dad5bfe08f3374b9c0ccd3b0b9657b85111f6ad8ec52a2984abaafd7c";
const IDENTITY: u64 = 0xf1af08fe8fe3503f;
/// The protocol hashes the password with its final zero byte.
const PASSWORD: &[u8] = b"abcdef\x00";
const PRIVATE_EXPONENT: &str = "1234567890abcdef1234567890abd3ef";
const CLIENT_PUBLIC: &str = concat!(
    "51ba66b7ccb0c953a773bfe61b08d3a309d55b44be5f3b93b433170d667b3c61",
    "76e8b2d8cd504d9a28e1bd4e55e72dc50b7aafcc63861a3f3827d68b275ef0f4",
    "98515dab61b8ced3ce0ab0a8cdccde4eb778c22b00b953d07536515601b6e2e7",
    "e36c92863199bc5647186eeb3a8415411754647b10ce89b5e247ba8d1a78249d",
    "03661e00cbcccd0147d40a781bf2897a59c4a399a7fc8c9da14173eba63a18cd",
    "4e53d2bc1032988ab1edf17c2710260d575faf7aeede7881db16256b549225a3",
);
const SERVER_PUBLIC: &str = concat!(
    "7935788f8ddf85f07ae3dfe92ec3ca527b20a03452793e860e61ed10a5bdade0",
    "3d71bcbdd69a8be76e38d9a76663f1a114ce861b59503d55ab5cca92cdb481ab",
    "ab4e68102422d1316750e6a4435319c3372d750c974c29db631d886fc9585f49",
    "28a64684d12c8b2b1cae0c729d0a6101bc6b9e442c9c220d6bedbb6f6884efa3",
    "ff4c7a1abc231a2bdda23ccc6e4b598fbe001cb734da65d5104d3611fddd421c",
    "a93937e8fb44a33204e70316495dc92b8b3ee409aeb45f9eefde963dd5c0e938",
);
const PASSWORD_HASH: &str = "ff4b625029202820019f16a1ed2a1e8d5e65a944";
const GROUP_HASH: &str = "11516552b27cd364a4ea23de2b72fe6eb340ce54";
const CLIENT_PROOF: &str = "6d8acf8f262567d93eb98d52df4fa3bb74e25615";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn number(s: &str) -> BigNum {
    BigNum::from_hex_str(s).unwrap()
}

/// The identity goes on the wire as little-endian words with swapped bytes.
fn identity_bytes() -> [u8; 8] {
    let mut bytes = IDENTITY.to_le_bytes();
    bytes
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .for_each(|pair| pair.swap(0, 1));
    bytes
}

fn password_hash(password: &[u8]) -> [u8; 20] {
    let mut inner = Sha1::new();
    inner.update(&identity_bytes());
    inner.update(b":");
    inner.update(password);
    let mut outer = Sha1::new();
    outer.update(&from_hex(SALT));
    outer.update(&inner.finish());
    outer.finish()
}

fn group_hash() -> [u8; 20] {
    let mut mixed = sha1(&from_hex(GROUP_PRIME));
    let generator = sha1(&[GROUP_GENERATOR]);
    mixed.iter_mut().zip(generator).for_each(|(a, b)| *a ^= b);
    mixed
}

#[test]
fn group_parameters_hash_to_the_protocol_constant() {
    assert_eq!(hex(&group_hash()), GROUP_HASH);
}

#[test]
fn password_hash_includes_the_final_zero_byte() {
    assert_eq!(hex(&password_hash(PASSWORD)), PASSWORD_HASH);
    assert_ne!(hex(&password_hash(b"abcdef")), PASSWORD_HASH);
}

#[test]
fn client_proof_matches_an_independent_calculation() {
    let mut ctx = BigNumContext::new().unwrap();
    let n = number(GROUP_PRIME);
    let g = BigNum::from_u32(GROUP_GENERATOR.into()).unwrap();
    let a = number(PRIVATE_EXPONENT);
    let x = BigNum::from_slice(&password_hash(PASSWORD)).unwrap();
    let (a_wire, b_wire) = (from_hex(CLIENT_PUBLIC), from_hex(SERVER_PUBLIC));
    assert_eq!((a_wire.len(), b_wire.len()), (192, 192));
    let mut public = BigNum::new().unwrap();
    public.mod_exp(&g, &a, &n, &mut ctx).unwrap();
    assert_eq!(public.to_vec(), a_wire);

    // S = (B - k * g^x) ^ (a + u * x) mod N
    let u = BigNum::from_slice(&sha1(&[a_wire.as_slice(), &b_wire].concat())).unwrap();
    let mut verifier = BigNum::new().unwrap();
    verifier.mod_exp(&g, &x, &n, &mut ctx).unwrap();
    let mut masked = BigNum::new().unwrap();
    masked
        .mod_mul(&number(MULTIPLIER), &verifier, &n, &mut ctx)
        .unwrap();
    let mut base = BigNum::new().unwrap();
    base.mod_sub(&number(SERVER_PUBLIC), &masked, &n, &mut ctx)
        .unwrap();
    let mut exponent = BigNum::new().unwrap();
    exponent.checked_mul(&u, &x, &mut ctx).unwrap();
    let mut total = BigNum::new().unwrap();
    total.checked_add(&exponent, &a).unwrap();
    let mut shared = BigNum::new().unwrap();
    shared.mod_exp(&base, &total, &n, &mut ctx).unwrap();

    let mut proof = Sha1::new();
    proof.update(&group_hash());
    proof.update(&sha1(&identity_bytes()));
    proof.update(&from_hex(SALT));
    proof.update(&a_wire);
    proof.update(&b_wire);
    for counter in 0..2u32 {
        proof.update(&sha1(
            &[shared.to_vec(), counter.to_be_bytes().to_vec()].concat(),
        ));
    }
    assert_eq!(hex(&proof.finish()), CLIENT_PROOF);
}

#[test]
fn client_messages_match_the_fixed_vector() {
    let mut client = ShClient::new(IDENTITY, PASSWORD, &from_hex(PRIVATE_EXPONENT)).unwrap();
    client.hello(&mut [0u8; 20]);

    let group = [
        from_hex("1000000400000002"),
        from_hex("300000c0"),
        from_hex(GROUP_PRIME),
        from_hex("40000001"),
        vec![GROUP_GENERATOR],
        from_hex("50000020"),
        from_hex(SALT),
    ]
    .concat();
    let mut out = vec![0u8; 4096];
    let n = client.group(&group, &mut out).unwrap();
    assert_eq!(
        hex(&out[..n]),
        format!("1000000400000003600000c0{CLIENT_PUBLIC}")
    );

    let server = from_hex(&format!("1000000400000004600000c0{SERVER_PUBLIC}"));
    let n = client.public(&server, &mut out).unwrap();
    assert_eq!(
        hex(&out[..n]),
        format!("100000040000000570000014{CLIENT_PROOF}")
    );
}
