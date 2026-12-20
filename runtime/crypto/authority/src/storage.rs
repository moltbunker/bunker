//! Grant the local CLI access to a single agent's owner storage. The
//! certificate names a storage-only writer. It conveys no release, agent
//! data sharing, wallet or deployment authority.

use ed25519_dalek::SigningKey;
use minicbor::Encoder;
use rustix::fs::{FileType, fstat};
use rustix::process::{geteuid, getpgrp};
use rustix::termios::tcgetpgrp;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::kit::StorageKey;
use crate::{Denied, Result, approval, kit, person, private_pipe, terminal, unlock_kit};

const DOMAIN: &str = "bunker/storage-writer";
const PREFIX: &[u8] = b"BSA1";

// The certificate is public. The other three fields go directly to the
// owner-side process and must never be sent to a replica.
fn issue(entropy: &kit::Entropy, owner: [u8; 32], agent: [u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    let signer = SigningKey::from_bytes(&*kit::owner(entropy)?);
    if signer.verifying_key().as_bytes() != &owner || agent == [0; 32] {
        return Err(Denied);
    }
    let seed = kit::storage(entropy, &agent, StorageKey::Writer)?;
    let writer = SigningKey::from_bytes(&seed).verifying_key();
    let data = kit::storage(entropy, &agent, StorageKey::Data)?;
    let local = kit::storage(entropy, &agent, StorageKey::Local)?;
    // Bind both other keys to this decision so a mismatched reply cannot
    // cause a write under a key the owner could never recover.
    let commitment = Sha256::new()
        .chain_update(b"bunker/storage/keys/v1\0")
        .chain_update(&data[..])
        .chain_update(&local[..])
        .finalize();
    let mut p = Encoder::new(Vec::new());
    p.map(7)?;
    p.u8(1)?.str(DOMAIN)?;
    p.u8(2)?.u8(1)?;
    p.u8(3)?.str("wasm")?;
    p.u8(4)?.bytes(&owner)?;
    p.u8(5)?.bytes(&agent)?;
    p.u8(6)?.bytes(writer.as_bytes())?;
    p.u8(7)?.bytes(&commitment)?;
    let cert = approval::sign_payload(&signer, &p.into_writer())?;
    drop(signer);
    let mut out = Zeroizing::new(Vec::with_capacity(PREFIX.len() + 96 + cert.len()));
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(&seed[..]);
    out.extend_from_slice(&data[..]);
    out.extend_from_slice(&local[..]);
    out.extend_from_slice(&cert);
    Ok(out)
}

pub(crate) fn access(path: &str, pin: &str, id: &str) -> Result<()> {
    let owner = approval::bytes32(pin)?;
    let agent = approval::bytes32(id)?;
    let input = person()?;
    let output = rustix::stdio::stdout();
    let stat = fstat(output)?;
    if owner == [0; 32]
        || agent == [0; 32]
        || tcgetpgrp(input)? != getpgrp()
        || stat.st_uid != geteuid().as_raw()
        || FileType::from_raw_mode(stat.st_mode) != FileType::Fifo
    {
        return Err(Denied);
    }
    private_pipe(output, &stat)?;
    terminal::tell(
        input,
        &format!(
            "\nUnlock storage for this agent\nOwner  {pin}\nAgent  {id}\nNetwork  wasm\n\
             The local command will receive keys to read, change and delete this agent's data \
             and open its local secrets.\nOnly continue if you started this command and trust it. \
             Press Ctrl-C to cancel.\n"
        ),
    )?;
    let answer = issue(&unlock_kit(path)?, owner, agent)?;
    // Keep the entire transfer in one write and out of shared stdout buffers.
    if tcgetpgrp(input)? != getpgrp() || rustix::io::write(output, &answer[..])? != answer.len() {
        return Err(Denied);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use minicbor::Decoder;

    #[test]
    fn a_restored_kit_recreates_one_scoped_writer() {
        let entropy = Zeroizing::new([0x7f; 16]);
        let owner = crate::vault::pin(&entropy).unwrap();
        let recovered = kit::entropy(&kit::indexes(&entropy)).unwrap();
        let agent = [0x11; 32];
        let first = issue(&entropy, owner, agent).unwrap();
        let second = issue(&recovered, owner, agent).unwrap();
        assert!(first == second);
        assert!(first.starts_with(PREFIX) && first.len() <= 512);
        let body = approval::verify(&first[100..], &owner, 512).unwrap();
        let mut d = Decoder::new(&body);
        assert_eq!(d.map().unwrap(), Some(7));
        assert_eq!(d.u8().unwrap(), 1);
        assert_eq!(d.str().unwrap(), DOMAIN);
        assert_eq!(d.u8().unwrap(), 2);
        assert_eq!(d.u8().unwrap(), 1);
        assert_eq!(d.u8().unwrap(), 3);
        assert_eq!(d.str().unwrap(), "wasm");
        assert_eq!(d.u8().unwrap(), 4);
        assert_eq!(d.bytes().unwrap(), owner);
        assert_eq!(d.u8().unwrap(), 5);
        assert_eq!(d.bytes().unwrap(), agent);
        let signer = SigningKey::from_bytes(first[4..36].try_into().unwrap());
        assert_eq!(d.u8().unwrap(), 6);
        assert_eq!(d.bytes().unwrap(), signer.verifying_key().as_bytes());
        assert_ne!(signer.verifying_key().as_bytes(), &owner);
        let other = issue(&entropy, owner, [0x12; 32]).unwrap();
        let owner_seed = kit::owner(&entropy).unwrap();
        let agent_key = kit::agent(&entropy, &agent, 1).unwrap();
        for at in [4, 36, 68] {
            let key = &first[at..at + 32];
            assert!(key != &owner_seed[..] && key != &agent_key[..]);
            assert!(!other.windows(32).any(|window| window == key));
            assert_eq!(first.windows(32).filter(|window| *window == key).count(), 1);
        }
        assert!(issue(&entropy, owner, [0; 32]).is_err());
        assert!(issue(&entropy, [0x12; 32], agent).is_err());
    }
}
