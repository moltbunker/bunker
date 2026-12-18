//! The recovery kit at a terminal. Each test gives the signer a new
//! pseudo-terminal and plays the person at its other end, who writes the
//! twelve words down, types them back and brings the owner key back in
//! another private directory, as on a new computer.

mod pty;

use std::fs::{self, File, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use pty::{Terminal, contains, directory, find};
use rustix::termios::LocalModes;
use sha2::{Digest, Sha256};

const PHRASE: &str = "synthetic-only test phrase";
const OTHER: &str = "another synthetic-only phrase";
const NEW: &str = "New owner passphrase, 16 characters or more: ";
const AGAIN: &str = "Type it again: ";
const ASK: &str = "Owner passphrase: ";
const WRITTEN: &str = "Press Enter when they are written down. ";
const DENIED: &str = "authority request denied\n";
const SCREEN: &[u8] = b"\x1b[?1049h";
const LEFT: &[u8] = b"\x1b[?1049l";

// The published BIP39 vectors for 16 bytes of 0x7f and of zero. The owner
// key of the first was worked out apart from this code, with Python's
// hashlib and hmac and Go's crypto/ed25519.
const LEGAL: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const LEGAL_OWNER: &str = "edb481daecbf889259fc80b23079ecb5d1f0db78dccf2ca573c21cbf49c18bde";
const ZERO: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

const LIST: &str = include_str!("../src/english.txt");

/// The 16 bytes behind twelve words, or nothing when a word is not in the
/// list or the check bits are wrong. Written apart from the signer's code.
fn kit_bytes(words: &[&str]) -> Option<[u8; 16]> {
    if words.len() != 12 {
        return None;
    }
    let list: Vec<&str> = LIST.lines().collect();
    let mut bits = String::new();
    for word in words {
        let at = list.iter().position(|w| w == word)?;
        bits.push_str(&format!("{at:011b}"));
    }
    let data = u128::from_str_radix(&bits[..128], 2).ok()?.to_be_bytes();
    let check = format!("{:08b}", Sha256::digest(data)[0]);
    (bits[128..] == check[..4]).then_some(data)
}

fn reply(owner: &str) -> (Option<i32>, String, String) {
    (Some(0), format!("{owner}\n"), String::new())
}

fn refused() -> (Option<i32>, String, String) {
    (Some(1), String::new(), DENIED.into())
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

/// Brings a vault back at `path`, with `typed` given at the first word.
fn restore(
    t: &mut Terminal,
    dir: &Path,
    path: &str,
    typed: &str,
    phrase: &str,
) -> (Option<i32>, String, String) {
    let child = t.run(dir, &["kit-restore", path]);
    t.shows("Word 1: ");
    t.types(format!("{typed}\n").as_bytes());
    t.shows(NEW);
    t.types(format!("{phrase}\n").as_bytes());
    t.shows(AGAIN);
    t.types(format!("{phrase}\n").as_bytes());
    t.finish(child)
}

/// Asks kit-check about `typed`, given at the first word.
fn check(t: &mut Terminal, dir: &Path, path: &str, typed: &str) -> (Option<i32>, String, String) {
    let child = t.run(dir, &["kit-check", path]);
    t.shows(ASK);
    t.types(format!("{PHRASE}\n").as_bytes());
    t.shows("Word 1: ");
    t.types(format!("{typed}\n").as_bytes());
    t.finish(child)
}

/// The twelve words on the last kit screen in `shown`, in order.
fn shown_words(shown: &str) -> Vec<String> {
    let start = shown.rfind("Your recovery kit").unwrap() + "Your recovery kit".len();
    let page = &shown[start..start + shown[start..].find("Write these").unwrap()];
    let tokens: Vec<&str> = page.split_whitespace().collect();
    assert_eq!(tokens.len(), 24, "{page:?}");
    let mut words = vec![String::new(); 12];
    for pair in tokens.chunks(2) {
        let at: usize = pair[0].parse().unwrap();
        words[at - 1] = pair[1].to_owned();
    }
    words
}

/// Answers the three words the signer asks for, all rightly or with the
/// answer at `wrong` mistaken, and returns the positions asked for.
fn answer(t: &mut Terminal, words: &[String], wrong: Option<usize>) -> Vec<usize> {
    t.shows("Type three of the words.");
    (0..3)
        .map(|i| {
            t.shows("Word ");
            let at: usize = t.shows(": ").trim_end_matches(": ").parse().unwrap();
            let right = words[at - 1].as_str();
            let typed = match (wrong == Some(i), right) {
                (false, _) => right,
                (true, "zoo") => "abandon",
                (true, _) => "zoo",
            };
            t.types(format!("{typed}\n").as_bytes());
            at
        })
        .collect()
}

fn last(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len())
        .rposition(|w| w == needle)
        .unwrap_or_else(|| panic!("never shown: {:?}", String::from_utf8_lossy(needle)))
}

/// The terminal was taken off the kit screen after `text` was last shown,
/// and no kit screen is open now.
fn left_after(t: &Terminal, text: &[u8]) {
    let left = last(&t.seen, LEFT);
    assert!(last(&t.seen, text) < left && last(&t.seen, SCREEN) < left);
    assert!(
        t.seen[..left].ends_with(b"\x1b[2J\x1b[H"),
        "not cleared first"
    );
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.push(path);
        }
    }
    found
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Signs a plan approval with the vault at `path` and checks it under
/// `owner`, as a verifier that knows only the owner key would.
fn signs_as(dir: &Path, path: &str, phrase: &str, owner: &str) {
    use ed25519_dalek::{Signature, VerifyingKey};
    use minicbor::{Decoder, Encoder};

    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600;
    let digest = "ab".repeat(32);
    let args = [
        "approve-plan",
        path,
        owner,
        "test-net",
        &digest,
        &expires.to_string(),
    ];
    let (code, signed, errors) = piped(dir, &args, phrase);
    assert_eq!((code, errors.as_str()), (Some(0), ""));
    let key = VerifyingKey::from_bytes(&decode(owner).try_into().unwrap()).unwrap();
    let envelope = decode(signed.trim_end());
    let mut d = Decoder::new(&envelope);
    assert_eq!(d.array().unwrap(), Some(4));
    let protected = d.bytes().unwrap();
    assert_eq!(d.map().unwrap(), Some(0));
    let payload = d.bytes().unwrap();
    let signature = Signature::from_bytes(d.bytes().unwrap().try_into().unwrap());
    assert_eq!(d.position(), envelope.len());
    let mut expected = Encoder::new(Vec::new());
    expected.map(6).unwrap();
    expected
        .u8(1)
        .unwrap()
        .str("bunker/plan-authorization")
        .unwrap();
    expected.u8(2).unwrap().u8(1).unwrap();
    expected.u8(3).unwrap().str("test-net").unwrap();
    expected.u8(4).unwrap().bytes(key.as_bytes()).unwrap();
    expected.u8(5).unwrap().bytes(&decode(&digest)).unwrap();
    expected.u8(6).unwrap().u64(expires).unwrap();
    assert_eq!(payload, expected.into_writer());
    let mut input = Encoder::new(Vec::new());
    input.array(4).unwrap();
    input.str("Signature1").unwrap();
    input.bytes(protected).unwrap();
    input.bytes(&[]).unwrap();
    input.bytes(payload).unwrap();
    key.verify_strict(&input.into_writer(), &signature).unwrap();
}

#[test]
fn a_kit_shown_on_one_computer_brings_the_same_owner_key_back_on_another() {
    let (first, second) = (directory(), directory());
    let vault = first.path().join("owner.vault");
    let path = vault.to_str().unwrap();
    let (code, owner, errors) = piped(first.path(), &["init", path], PHRASE);
    assert_eq!((code, errors.as_str()), (Some(0), ""));
    let owner = owner.trim_end().to_owned();

    let mut t = Terminal::open();
    let child = t.run(first.path(), &["kit-make", path]);
    t.shows(ASK);
    t.types(format!("{PHRASE}\n").as_bytes());
    let shown = t.shows(WRITTEN);
    // On the kit screen nothing is echoed by the terminal and no key can
    // send a signal.
    assert!(
        !t.modes()
            .intersects(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG)
    );
    let words = shown_words(&shown);
    let refs: Vec<&str> = words.iter().map(String::as_str).collect();
    let kit = kit_bytes(&refs).expect("the words shown carry their check bits");
    t.types(b"\n");
    let asked = answer(&mut t, &words, None);
    assert!(asked.windows(2).all(|p| p[0] < p[1]) && (1..=12).contains(&asked[2]));
    // The reply is exactly the owner key that init gave, and nothing else.
    assert_eq!(t.finish(child), reply(&owner));
    assert!(t.restored());
    let row = format!("    1  {}", words[0]);
    assert!(find(&t.seen, SCREEN).unwrap() < find(&t.seen, row.as_bytes()).unwrap());
    left_after(&t, row.as_bytes());
    t.shows("Your kit is right.");
    assert!(last(&t.seen, b"Your kit is right.") > last(&t.seen, LEFT));

    // Neither the words nor the 16 bytes behind them are in any file.
    let sentence = words.join(" ");
    for file in files(first.path()) {
        let data = fs::read(&file).unwrap();
        assert!(!contains(&data, sentence.as_bytes()) && !contains(&data, &kit));
    }

    // Pasted all at once in capitals at the first word.
    assert_eq!(
        check(&mut t, first.path(), path, &sentence.to_uppercase()),
        reply(&owner)
    );
    t.shows("These words are the kit for this owner key.");
    assert!(t.restored());

    // On the new computer: pasted as a numbered list, whose digits and
    // punctuation are left out, under a passphrase of its own.
    let numbered: String = words
        .iter()
        .enumerate()
        .map(|(i, w)| format!("{}. {w}, ", i + 1))
        .collect();
    let copy = second.path().join("owner.vault");
    let copy_path = copy.to_str().unwrap();
    assert_eq!(
        restore(&mut t, second.path(), copy_path, &numbered, OTHER),
        reply(&owner)
    );
    assert!(t.restored());
    left_after(&t, format!("{}  {}", words[10], words[11]).as_bytes());
    let sealed = fs::read(&copy).unwrap();
    assert!(sealed.len() == 80 && sealed.starts_with(b"BKAUTH02") && !contains(&sealed, &kit));
    // A new release journal starts beside it.
    let names = entries(second.path());
    assert_eq!(names.len(), 3, "{names:?}");
    assert!(names.contains(&"owner.vault".into()));
    assert!(names.contains(&".bunker-research-issuance-v1".into()));

    assert_eq!(
        piped(second.path(), &["public-key", copy_path], OTHER),
        reply(&owner)
    );
    assert_eq!(
        piped(second.path(), &["public-key", copy_path], PHRASE),
        refused()
    );
    signs_as(second.path(), copy_path, OTHER, &owner);
}

#[test]
fn kit_check_refuses_any_words_but_the_vaults_own() {
    let dir = directory();
    let vault = dir.path().join("owner.vault");
    let path = vault.to_str().unwrap();
    let mut t = Terminal::open();
    // Capitals are taken as small letters. Digits and punctuation inside a
    // word are left out, so "le1gal" is "legal". Arrow keys, in both forms
    // a terminal sends them, and the marks around pasted text are dropped,
    // and tabs between pasted words count as spaces.
    let noisy = "Le1gal WIN\x1b[DNER thank, \x1b[200~year\twave\tsausage\x1b[201~ \
                 worth \x1bOAuseful legal winner thank yel.low";
    assert_eq!(
        restore(&mut t, dir.path(), path, noisy, PHRASE),
        reply(LEGAL_OWNER)
    );

    // Each of these still has valid check bits, so only the comparison with
    // the vault's own kit can refuse it.
    let legal: Vec<&str> = LEGAL.split(' ').collect();
    let mut swapped = legal.clone();
    swapped.swap(0, 2);
    let mut replaced = legal.clone();
    replaced[0] = "absent";
    let zero: Vec<&str> = ZERO.split(' ').collect();
    for typed in [&swapped, &replaced, &zero] {
        assert!(kit_bytes(typed).is_some());
        assert_eq!(check(&mut t, dir.path(), path, &typed.join(" ")), refused());
        t.shows("These words are not the kit for this owner key.");
        assert!(t.restored());
    }

    // A word outside the list is not taken. The same word is asked for
    // again, and Escape there ends the check.
    let child = t.run(dir.path(), &["kit-check", path]);
    t.shows(ASK);
    t.types(format!("{PHRASE}\n").as_bytes());
    t.shows("Word 1: ");
    t.types(format!("{} legall\n", legal[..11].join(" ")).as_bytes());
    t.shows("That is not a kit word.");
    t.shows("Word 12: ");
    t.types(b"yel\x1b");
    assert_eq!(t.finish(child), refused());
    assert!(t.restored());
    left_after(&t, b"Word 12: ");
}

#[test]
fn kit_make_refuses_wrong_answers_and_keys_that_cancel() {
    let dir = directory();
    let vault = dir.path().join("owner.vault");
    let path = vault.to_str().unwrap();
    let mut t = Terminal::open();
    // Pasted one word per line.
    assert_eq!(
        restore(&mut t, dir.path(), path, &LEGAL.replace(' ', "\n"), PHRASE),
        reply(LEGAL_OWNER)
    );
    let words: Vec<String> = LEGAL.split(' ').map(String::from).collect();

    // One wrong answer in three is enough to fail a round.
    let child = t.run(dir.path(), &["kit-make", path]);
    t.shows(ASK);
    t.types(format!("{PHRASE}\n").as_bytes());
    for round in 0..3 {
        assert_eq!(shown_words(&t.shows(WRITTEN)), words);
        t.types(b"\n");
        answer(&mut t, &words, Some(round));
        if round < 2 {
            t.shows("That doesn't match. Press Enter to see the words again. ");
            t.types(b"\n");
        }
    }
    assert_eq!(t.finish(child), refused());
    assert!(t.restored());
    left_after(&t, b"    1  legal");
    t.shows("The kit was not checked.");

    // Ctrl-C and Escape while the words are on the screen.
    for key in [b"\x03", b"\x1b"] {
        let child = t.run(dir.path(), &["kit-make", path]);
        t.shows(ASK);
        t.types(format!("{PHRASE}\n").as_bytes());
        t.shows(WRITTEN);
        t.types(key);
        assert_eq!(t.finish(child), refused());
        assert!(t.restored());
        left_after(&t, WRITTEN.as_bytes());
    }
}

#[test]
fn kit_restore_refuses_bad_words_and_leaves_nothing_behind() {
    let dir = directory();
    let vault = dir.path().join("owner.vault");
    let path = vault.to_str().unwrap();
    let mut t = Terminal::open();

    // Twelve words and one more at one prompt, whether or not the last is a
    // list word, then a set whose check bits are wrong.
    let legal: Vec<&str> = LEGAL.split(' ').collect();
    let mut swapped = legal.clone();
    swapped.swap(0, 1);
    assert!(kit_bytes(&swapped).is_none());
    let child = t.run(dir.path(), &["kit-restore", path]);
    for (round, typed) in [
        format!("{LEGAL} zoo"),
        format!("{LEGAL} notaword"),
        swapped.join(" "),
    ]
    .iter()
    .enumerate()
    {
        if round > 0 {
            t.shows("Those twelve words don't belong together.");
        }
        t.shows("Word 1: ");
        t.types(format!("{typed}\n").as_bytes());
    }
    assert_eq!(t.finish(child), refused());
    assert!(t.restored());
    t.shows("That is not a kit. Nothing was made.");
    assert_eq!(entries(dir.path()), Vec::<String>::new());

    // Ctrl-C, Ctrl-D and Escape in the middle of a word, and Ctrl-C right
    // after an Escape or inside the code that an arrow key would send.
    for key in [
        &b"\x03"[..],
        b"\x04",
        b"\x1b",
        b"\x1b\x03",
        b"\x1b[\x03",
        b"\x1bO\x03",
    ] {
        let child = t.run(dir.path(), &["kit-restore", path]);
        t.shows("Word 1: ");
        t.types(b"legal win");
        t.shows("legal win");
        assert!(!t.modes().intersects(LocalModes::ICANON | LocalModes::ISIG));
        t.types(key);
        assert_eq!(t.finish(child), refused());
        assert!(t.restored());
        left_after(&t, b"legal win");
    }
    assert_eq!(entries(dir.path()), Vec::<String>::new());

    // The two new passphrases differ.
    let child = t.run(dir.path(), &["kit-restore", path]);
    t.shows("Word 1: ");
    t.types(format!("{LEGAL}\n").as_bytes());
    t.shows(NEW);
    t.types(format!("{PHRASE}\n").as_bytes());
    t.shows(AGAIN);
    t.types(format!("{OTHER}\n").as_bytes());
    assert_eq!(t.finish(child), refused());
    t.shows("The two differ. No vault was made.");
    assert!(t.restored());
    assert_eq!(entries(dir.path()), Vec::<String>::new());

    // A new passphrase of 15 bytes is refused at once, on the ordinary
    // screen, after the words were found to be a kit.
    let from = t.seen.len();
    let child = t.run(dir.path(), &["kit-restore", path]);
    t.shows("Word 1: ");
    t.types(format!("{LEGAL}\n").as_bytes());
    t.shows("The words are a kit.");
    assert!(last(&t.seen, LEFT) < last(&t.seen, b"The words are a kit."));
    t.shows(NEW);
    t.types(b"fifteen letters\n");
    assert_eq!(t.finish(child), refused());
    t.shows("That is shorter than 16 characters. No vault was made.");
    assert!(!contains(&t.seen[from..], AGAIN.as_bytes()));
    assert!(t.restored());
    assert_eq!(entries(dir.path()), Vec::<String>::new());

    // None of that stands in the way of a restore, and a restore never
    // replaces a vault that is there.
    assert_eq!(
        restore(&mut t, dir.path(), path, LEGAL, PHRASE),
        reply(LEGAL_OWNER)
    );
    let (before, names) = (fs::read(&vault).unwrap(), entries(dir.path()));
    let from = t.seen.len();
    let child = t.run(dir.path(), &["kit-restore", path]);
    assert_eq!(t.finish(child), refused());
    assert!(!contains(&t.seen[from..], SCREEN));
    assert_eq!(
        (fs::read(&vault).unwrap(), entries(dir.path())),
        (before, names)
    );

    // A folder that holds the remains of another journal cannot take the
    // key, and says so.
    let other = dir.path().join("other");
    for made in [other.clone(), other.join(".bunker-research-issuance-v1")] {
        fs::create_dir(&made).unwrap();
        fs::set_permissions(&made, Permissions::from_mode(0o700)).unwrap();
    }
    let lost = other.join("owner.vault");
    assert_eq!(
        restore(&mut t, &other, lost.to_str().unwrap(), LEGAL, PHRASE),
        refused()
    );
    t.shows("The owner folder could not take the key.");
    assert!(t.restored() && !lost.exists());
    assert_eq!(entries(&other), [".bunker-research-issuance-v1"]);
}

#[test]
fn kit_commands_refuse_without_a_terminal_and_read_nothing() {
    let dir = directory();
    let vault = dir.path().join("owner.vault");
    let path = vault.to_str().unwrap();
    assert_eq!(piped(dir.path(), &["init", path], PHRASE).0, Some(0));
    let fresh = dir.path().join("fresh.vault");
    let commands = [
        ("kit-make", path),
        ("kit-check", path),
        ("kit-restore", fresh.to_str().unwrap()),
    ];
    for (command, target) in commands {
        let run = |stdin: Stdio| {
            let out = Command::new(env!("CARGO_BIN_EXE_bunker-authority"))
                .env_clear()
                .current_dir(dir.path())
                .args([command, target])
                .stdin(stdin)
                .output()
                .unwrap();
            (
                out.status.code(),
                String::from_utf8(out.stdout).unwrap(),
                String::from_utf8(out.stderr).unwrap(),
            )
        };
        assert_eq!(run(File::open("/dev/null").unwrap().into()), refused());
        // A pipe holding a passphrase: it is refused, and what was waiting
        // in the pipe is still there afterwards.
        let (reader, mut writer) = std::io::pipe().unwrap();
        let mut kept = reader.try_clone().unwrap();
        writer.write_all(format!("{PHRASE}\n").as_bytes()).unwrap();
        drop(writer);
        assert_eq!(run(reader.into()), refused(), "{command}");
        let mut left = String::new();
        kept.read_to_string(&mut left).unwrap();
        assert_eq!(
            left,
            format!("{PHRASE}\n"),
            "{command} took the passphrase from the pipe"
        );
    }
    assert!(!fresh.exists());
}

#[test]
fn an_older_vault_still_signs_and_has_no_kit() {
    use argon2::{Algorithm, Argon2, Params, Version};
    use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
    use ed25519_dalek::SigningKey;

    // The first layout, made here as the signer made it before kits: magic,
    // salt and nonce as associated data, then a random seed and its tag.
    let dir = directory();
    let vault = dir.path().join("owner.vault");
    let path = vault.to_str().unwrap();
    let seed = [0x5a; 32];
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
    body.copy_from_slice(&seed);
    let nonce = XNonce::try_from(&header[24..]).unwrap();
    let tag = XChaCha20Poly1305::new_from_slice(&key)
        .unwrap()
        .encrypt_inout_detached(&nonce, header, body.into())
        .unwrap();
    end.copy_from_slice(&tag);
    fs::write(&vault, &data).unwrap();
    fs::set_permissions(&vault, Permissions::from_mode(0o600)).unwrap();
    let owner = hex(SigningKey::from_bytes(&seed).verifying_key().as_bytes());

    assert_eq!(
        piped(dir.path(), &["public-key", path], PHRASE),
        reply(&owner)
    );
    signs_as(dir.path(), path, PHRASE, &owner);

    // Said before any passphrase is asked for, and no kit screen opens.
    let mut t = Terminal::open();
    for command in ["kit-make", "kit-check"] {
        let from = t.seen.len();
        let child = t.run(dir.path(), &[command, path]);
        assert_eq!(t.finish(child), refused());
        let shown = &t.seen[from..];
        assert!(contains(
            shown,
            b"This owner key was made before recovery kits. It has none."
        ));
        assert!(!contains(shown, ASK.as_bytes()) && !contains(shown, SCREEN));
        assert!(t.restored());
    }
    assert_eq!(fs::read(&vault).unwrap(), data);
}

#[test]
fn kit_make_and_check_say_when_the_owner_key_does_not_open() {
    const SHUT: &str = "The owner key did not open. Check the passphrase.";
    let dir = directory();
    let vault = dir.path().join("owner.vault");
    let path = vault.to_str().unwrap();
    let mut t = Terminal::open();
    assert_eq!(
        restore(&mut t, dir.path(), path, LEGAL, PHRASE),
        reply(LEGAL_OWNER)
    );
    let data = fs::read(&vault).unwrap();

    // A wrong passphrase, then one byte changed: in the sealed kit, at the
    // start of the layout's name, or at its end, so that it names the older
    // layout at the wrong size. Each is asked for the passphrase and gets no
    // kit screen.
    let cases = [
        ("kit-make", "wrong synthetic phrase", None),
        ("kit-check", "wrong synthetic phrase", None),
        ("kit-make", PHRASE, Some((48, data[48] ^ 1))),
        ("kit-check", PHRASE, Some((0, b'X'))),
        ("kit-make", PHRASE, Some((7, b'1'))),
    ];
    for (command, phrase, change) in cases {
        let mut changed = data.clone();
        if let Some((at, value)) = change {
            changed[at] = value;
        }
        fs::write(&vault, &changed).unwrap();
        let from = t.seen.len();
        let child = t.run(dir.path(), &[command, path]);
        t.shows(ASK);
        t.types(format!("{phrase}\n").as_bytes());
        assert_eq!(t.finish(child), refused());
        t.shows(SHUT);
        assert!(t.restored() && !contains(&t.seen[from..], SCREEN));
    }

    // A prompt that was cancelled is not called a wrong passphrase.
    fs::write(&vault, &data).unwrap();
    for command in ["kit-make", "kit-check"] {
        let from = t.seen.len();
        let child = t.run(dir.path(), &[command, path]);
        t.shows(ASK);
        t.types(b"\x03");
        assert_eq!(t.finish(child), refused());
        assert!(t.restored() && !contains(&t.seen[from..], SHUT.as_bytes()));
    }
}
