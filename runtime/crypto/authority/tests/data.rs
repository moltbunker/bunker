//! Agent data keys through the real signer. A vault brought back at a
//! terminal from the published 0x7f kit must give the agent keys that were
//! worked out apart from the signer, with Python's hashlib and hmac and Go's
//! crypto/ecdh, and must open a key that Go's crypto/hpke sealed to one of
//! them. A vault from before the kit and a wrong passphrase get the plain
//! refusal and nothing else.

mod pty;

use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, Mac};
use minicbor::{Decoder, Encoder};
use pty::{Terminal, contains, directory};
use sha2::{Digest, Sha256};

const PHRASE: &str = "synthetic-only test phrase";
const WRONG: &str = "another synthetic-only phrase";
const DENIED: &str = "authority request denied\n";
const LEGAL: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const LEGAL_OWNER: &str = "edb481daecbf889259fc80b23079ecb5d1f0db78dccf2ca573c21cbf49c18bde";
// The kit's owner seed and data key, which must never be in a reply.
const SECRETS: [&str; 3] = [
    "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
    "de7605e79af3af51db7f6769d9bad9fb53897cb8da80e017b3c215d90143815d",
    "547e0625edbe536c12bd8522938ae217ca1c54b54fd21ab43d3d6ccd631bc58d",
];
const AGENT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
// Epoch, the agent's X25519 secret and its public half.
const KEYS: [(u64, &str, &str); 3] = [
    (
        1,
        "851b526fb265b4ad585d552dda8ca30653f7bdd50cca1432b84f5a93543b8761",
        "5652d7dd73cb3d46ad63fdac39e6d3eefeaaea5e0a676cab2572511b7ccf0b17",
    ),
    (
        2,
        "f8609a7b3b16f006e2c98efe723b88f4d93bb296622e8afd70b22d3f0b2dd0d6",
        "1e1f4203fba1100b1258d4f96b5f42b5d2516cf4bef1491ff3b65b7c8dc3d825",
    ),
    (
        i64::MAX as u64,
        "774661ec02709776c46a106a3ce68bebbe45bb11e956dabb95b6feb200fb9c95",
        "4f244d3601423937b4fb6f05934912406ceeb98b7e6471dfea4a179cedb9a90d",
    ),
];
// Node boxes: the secret is 32 bytes of one value, the public half is from
// Go's crypto/ecdh. In rising order of the public half.
const BOXES: [(u8, &str); 4] = [
    (
        0x84,
        "016fe972ee15bffc83ff35d19d3e149a4a515dc1515bf05c6b182928ae3cb914",
    ),
    (
        0x42,
        "132c442be010fbd57e72603328aa76e71fccc1503aae219327d14d9c9993f472",
    ),
    (
        0x21,
        "7d34a4815fa6b982535e60af3bd9b49556816080f1641ff81d2b7c8ae8268a44",
    ),
    (
        0x63,
        "815fb6314405e007d04ed215c223d5cd4b799d07bb7189ad10dbf324ea534271",
    ),
];
// Sealed by Go's crypto/hpke to the epoch 1 key under "bunker test item".
// It holds the bytes a0 to bf.
const ITEM_INFO: &str = "62756e6b65722074657374206974656d";
const ITEM_WRAP: &str = "312ce4b9a0f7875b2293020a387e1697c8e75233b00bccff8f691e9fb5119f42b11a58ece406fde04b66d223ab1e859cbb55b62fc01a43bb228ffdb7e14f72e32a620d226df40575a95e29ed6dabd7ac";
// The bounds a node puts on the signed record and on the whole reply.
const NODE_SIGNED: usize = 512;
const NODE_REPLY: usize = 1024;

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn piped(dir: &Path, args: &[&str], phrase: &str) -> (Option<i32>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bunker-authority"))
        .env_clear()
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = writeln!(child.stdin.take().unwrap(), "{phrase}");
    let out = child.wait_with_output().unwrap();
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn refused() -> (Option<i32>, String, String) {
    (Some(1), String::new(), DENIED.into())
}

/// The one line of a reply that succeeded, decoded.
fn answer(reply: (Option<i32>, String, String)) -> Vec<u8> {
    let (code, out, errors) = reply;
    assert_eq!((code, errors.as_str()), (Some(0), ""));
    let line = out.strip_suffix('\n').unwrap();
    assert!(
        !line.is_empty()
            && line
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    for secret in SECRETS.iter().chain(KEYS.iter().map(|k| &k.1)) {
        assert!(!line.contains(secret) && !contains(&decode(line), &decode(secret)));
    }
    assert!(!out.contains(PHRASE));
    decode(line)
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// HPKE base mode open (RFC 9180, DHKEM X25519 HKDF-SHA256, HKDF-SHA256,
/// ChaCha20-Poly1305), written here apart from the signer's own.
fn hpke_open(secret: &[u8; 32], info: &[u8], wrap: &[u8]) -> Option<[u8; 32]> {
    const KEM: &[u8] = b"KEM\x00\x20";
    const SUITE: &[u8] = b"HPKE\x00\x20\x00\x01\x00\x03";
    let extract = |suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]| {
        hmac(salt, &[b"HPKE-v1", suite, label, ikm])
    };
    let expand = |suite: &[u8], prk: &[u8; 32], label: &[u8], info: &[u8], length: u16| {
        let out = hmac(
            prk,
            &[&length.to_be_bytes(), b"HPKE-v1", suite, label, info, &[1]],
        );
        out[..usize::from(length)].to_vec()
    };
    let enc: [u8; 32] = wrap[..32].try_into().unwrap();
    let dh = MontgomeryPoint(enc).mul_clamped(*secret).to_bytes();
    let mine = MontgomeryPoint::mul_base_clamped(*secret).to_bytes();
    let prk = extract(KEM, b"", b"eae_prk", &dh);
    let shared = expand(KEM, &prk, b"shared_secret", &[&enc[..], &mine].concat(), 32);
    let context = [
        &[0u8][..],
        &extract(SUITE, b"", b"psk_id_hash", b""),
        &extract(SUITE, b"", b"info_hash", info),
    ]
    .concat();
    let secret = extract(SUITE, &shared, b"secret", b"");
    let key = expand(SUITE, &secret, b"key", &context, 32);
    let nonce: [u8; 12] = expand(SUITE, &secret, b"base_nonce", &context, 12)
        .try_into()
        .unwrap();
    let mut out: [u8; 32] = wrap[32..64].try_into().unwrap();
    ChaCha20Poly1305::new_from_slice(&key)
        .unwrap()
        .decrypt_inout_detached(
            &Nonce::from(nonce),
            b"",
            (&mut out[..]).into(),
            &Tag::try_from(&wrap[64..]).unwrap(),
        )
        .ok()?;
    Some(out)
}

/// Asks for a record and checks it as a node would, against what was worked
/// out apart from the signer. Returns the size of the signed record and of
/// the whole reply.
fn grant(dir: &Path, path: &str, network: &str, key: usize, boxes: &[usize]) -> (usize, usize) {
    let (epoch, secret, public) = KEYS[key];
    let issued = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let holders: String = boxes.iter().map(|b| BOXES[*b].1).collect();
    let holders = if holders.is_empty() {
        "-".into()
    } else {
        holders
    };
    let args = [
        "approve-data",
        path,
        LEGAL_OWNER,
        network,
        AGENT,
        &epoch.to_string(),
        &issued.to_string(),
        &holders,
    ];
    let reply = answer(piped(dir, &args, PHRASE));

    let mut d = Decoder::new(&reply);
    assert_eq!(d.array().unwrap(), Some(2));
    let signed = d.bytes().unwrap();
    let mut s = Decoder::new(signed);
    assert_eq!(s.array().unwrap(), Some(4));
    let protected = s.bytes().unwrap();
    assert_eq!(s.map().unwrap(), Some(0));
    let payload = s.bytes().unwrap();
    let signature = Signature::from_bytes(s.bytes().unwrap().try_into().unwrap());
    assert_eq!(s.position(), signed.len());
    let mut input = Encoder::new(Vec::new());
    input.array(4).unwrap().str("Signature1").unwrap();
    input.bytes(protected).unwrap().bytes(&[]).unwrap();
    input.bytes(payload).unwrap();
    let owner = VerifyingKey::from_bytes(&decode(LEGAL_OWNER).try_into().unwrap()).unwrap();
    owner
        .verify_strict(&input.into_writer(), &signature)
        .unwrap();

    let mut expected = Encoder::new(Vec::new());
    expected.map(9).unwrap();
    expected.u8(1).unwrap().str("bunker/agent-data").unwrap();
    expected.u8(2).unwrap().u8(1).unwrap();
    expected.u8(3).unwrap().str(network).unwrap();
    expected.u8(4).unwrap().bytes(&decode(LEGAL_OWNER)).unwrap();
    expected.u8(5).unwrap().bytes(&decode(AGENT)).unwrap();
    expected.u8(6).unwrap().u64(epoch).unwrap();
    expected.u8(7).unwrap().bytes(&decode(public)).unwrap();
    expected.u8(8).unwrap().array(boxes.len() as u64).unwrap();
    for b in boxes {
        expected.bytes(&decode(BOXES[*b].1)).unwrap();
    }
    expected.u8(9).unwrap().u64(issued).unwrap();
    assert_eq!(payload, expected.into_writer());

    // Each wrap opens for its own node to the agent's secret, under the
    // digest of this record and that node's box, and for no other node.
    let digest = Sha256::digest(payload);
    assert_eq!(d.array().unwrap(), Some(boxes.len() as u64));
    for (i, b) in boxes.iter().enumerate() {
        let wrap = d.bytes().unwrap();
        assert_eq!(wrap.len(), 80);
        let (seed, box_key) = BOXES[*b];
        let info = [
            &b"bunker/agent-data/key/v1\0"[..],
            &digest,
            &decode(box_key),
        ]
        .concat();
        assert_eq!(
            hpke_open(&[seed; 32], &info, wrap),
            Some(decode(secret).try_into().unwrap())
        );
        let other = BOXES[boxes[(i + 1) % boxes.len()]];
        if other.0 != seed {
            assert_eq!(hpke_open(&[other.0; 32], &info, wrap), None);
        }
    }
    assert_eq!(d.position(), reply.len());
    (signed.len(), reply.len())
}

#[test]
fn a_kit_restored_vault_gives_the_agent_keys_written_down_and_nothing_else() {
    let dir = directory();
    let vault = dir.path().join("owner.vault");
    let path = vault.to_str().unwrap();
    let mut t = Terminal::open();
    let child = t.run(dir.path(), &["kit-restore", path]);
    t.shows("Word 1: ");
    t.types(format!("{LEGAL}\n").as_bytes());
    t.shows("16 characters or more: ");
    t.types(format!("{PHRASE}\n").as_bytes());
    t.shows("Type it again: ");
    t.types(format!("{PHRASE}\n").as_bytes());
    assert_eq!(
        t.finish(child),
        (Some(0), format!("{LEGAL_OWNER}\n"), String::new())
    );

    grant(dir.path(), path, "wasm", 0, &[1, 2]);
    grant(dir.path(), path, "wasm", 1, &[]);
    // The largest record there can be still fits what a node accepts.
    let (signed, reply) = grant(dir.path(), path, &"n".repeat(64), 2, &[0, 1, 2, 3]);
    assert!(
        signed <= NODE_SIGNED && reply <= NODE_REPLY,
        "{signed} {reply}"
    );

    // The owner opens what Go sealed to the agent's key, and only that is
    // in the reply.
    let open = [
        "data-open",
        path,
        LEGAL_OWNER,
        AGENT,
        "1",
        ITEM_INFO,
        ITEM_WRAP,
    ];
    let item: Vec<u8> = (0xa0..=0xbf).collect();
    assert_eq!(answer(piped(dir.path(), &open, PHRASE)), item);

    // A wrong passphrase gets the plain refusal for both.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let ask = [
        "approve-data",
        path,
        LEGAL_OWNER,
        "wasm",
        AGENT,
        "1",
        &now,
        "-",
    ];
    assert_eq!(piped(dir.path(), &ask, WRONG), refused());
    assert_eq!(piped(dir.path(), &open, WRONG), refused());

    // A vault from before the kit opens and signs under this passphrase,
    // and is refused for both, as it has no data key.
    let old = directory();
    let older = old.path().join("owner.vault");
    let older_path = older.to_str().unwrap();
    let seed = [0x5a; 32];
    fs::write(&older, older_vault(&seed)).unwrap();
    fs::set_permissions(&older, Permissions::from_mode(0o600)).unwrap();
    let pin = hex(ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .as_bytes());
    assert_eq!(
        piped(old.path(), &["public-key", older_path], PHRASE),
        (Some(0), format!("{pin}\n"), String::new())
    );
    let ask = [
        "approve-data",
        older_path,
        &pin,
        "wasm",
        AGENT,
        "1",
        &now,
        "-",
    ];
    assert_eq!(piped(old.path(), &ask, PHRASE), refused());
    let open = [
        "data-open",
        older_path,
        &pin,
        AGENT,
        "1",
        ITEM_INFO,
        ITEM_WRAP,
    ];
    assert_eq!(piped(old.path(), &open, PHRASE), refused());
}

/// The first layout, as the signer made it before kits: magic, salt and
/// nonce as associated data, then a random seed and its tag.
fn older_vault(seed: &[u8; 32]) -> Vec<u8> {
    use argon2::{Algorithm, Argon2, Params, Version};
    use chacha20poly1305::XChaCha20Poly1305;
    let mut data = vec![0u8; 96];
    data[..8].copy_from_slice(b"BKAUTH01");
    for (i, byte) in data[8..48].iter_mut().enumerate() {
        *byte = i as u8 + 1;
    }
    let mut key = [0u8; 32];
    let params = Params::new(65536, 3, 4, Some(32)).unwrap();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(PHRASE.as_bytes(), &data[8..24], &mut key)
        .unwrap();
    let (header, rest) = data.split_at_mut(48);
    let (body, end) = rest.split_at_mut(32);
    body.copy_from_slice(seed);
    let nonce = chacha20poly1305::XNonce::try_from(&header[24..]).unwrap();
    let tag = XChaCha20Poly1305::new_from_slice(&key)
        .unwrap()
        .encrypt_inout_detached(&nonce, header, body.into())
        .unwrap();
    end.copy_from_slice(&tag);
    data
}
