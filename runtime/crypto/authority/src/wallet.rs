//! The local EVM authority derives a single account and reconstructs every
//! message it signs. The daemon supplies public terms, never signing bytes.

use std::fmt::Write;

use bip32::XPrv;
use k256::ecdsa::SigningKey;
use tiny_keccak::{Hasher, Keccak};
use zeroize::Zeroizing;

use crate::{
    Denied, Result, approval::decode_hex, hex, kit, kit_of, now, person, terminal, typed_kit,
    unlock_kit,
};

#[cfg(test)]
mod tests;

const PATH: &str = "m/44'/60'/0'/0/0";
const CHAIN: u64 = 31337;
const SCALE: u128 = 1_000_000_000_000_000_000;
const CAP: u128 = 100_000_000_000 * SCALE;
const LAST_UNIX: u64 = 253_402_300_799;
const SPONSORED: &str =
    "Sponsored(address payer,address sponsor,uint256 nonce,uint256 deadline,bytes32 callHash)";
const PERMIT: &str =
    "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)";
const DOMAIN: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

type Word = [u8; 32];

fn key(entropy: &[u8; 16]) -> Result<XPrv> {
    let path = PATH.parse().map_err(|_| Denied)?;
    XPrv::derive_from_path(&kit::seed(entropy)?[..], &path).map_err(|_| Denied)
}

fn account(key: &SigningKey) -> Word {
    let point = key.verifying_key().to_encoded_point(false);
    let mut address = hash(&point.as_bytes()[1..]);
    address[..12].fill(0);
    address
}

fn checked_address(entropy: &[u8; 16], expected: Option<Word>) -> Result<String> {
    let actual = account(key(entropy)?.private_key());
    if expected.is_some_and(|pin| pin != actual) {
        return Err(Denied);
    }
    Ok(format!("0x{}", hex(&actual[12..])))
}

pub(super) fn address(path: &str, expected: Option<&str>) -> Result<String> {
    let pin = expected.map(address_word).transpose()?;
    checked_address(&*unlock_kit(path)?, pin)
}

fn hash(data: &[u8]) -> Word {
    let mut result = [0; 32];
    let mut hasher = Keccak::v256();
    hasher.update(data);
    hasher.finalize(&mut result);
    result
}

fn fixed(text: &str, offset: usize) -> Result<Word> {
    let mut value = [0; 32];
    decode_hex(text.strip_prefix("0x").ok_or(Denied)?, &mut value[offset..])?;
    if value == [0; 32] {
        return Err(Denied);
    }
    Ok(value)
}

fn address_word(text: &str) -> Result<Word> {
    fixed(text, 12)
}

fn distinct(addresses: &[Word]) -> Result<()> {
    for (index, address) in addresses.iter().enumerate() {
        if addresses[..index].contains(address) {
            return Err(Denied);
        }
    }
    Ok(())
}

fn decimal<T: std::str::FromStr + ToString>(text: &str) -> Result<T> {
    let n = text.parse::<T>().map_err(|_| Denied)?;
    if n.to_string() != text {
        return Err(Denied);
    }
    Ok(n)
}

fn bunker(amount: u128) -> String {
    let value = format!("{}.{:018}", amount / SCALE, amount % SCALE);
    value.trim_end_matches('0').trim_end_matches('.').to_owned()
}

// Every accepted ABI argument is a single static word. Prices and total
// charges are bounded by the BUNKER supply cap before encoding.
fn uint(n: impl Into<u128>) -> Word {
    let mut word = [0; 32];
    word[16..].copy_from_slice(&n.into().to_be_bytes());
    word
}

fn structure(kind: &str, values: &[Word]) -> Word {
    hash(&[&hash(kind.as_bytes())[..], values.as_flattened()].concat())
}

fn typed(name: &str, version: &str, contract: Word, message: Word) -> Word {
    let domain = structure(
        DOMAIN,
        &[
            hash(name.as_bytes()),
            hash(version.as_bytes()),
            uint(CHAIN),
            contract,
        ],
    );
    hash(&[b"\x19\x01".as_slice(), &domain, &message].concat())
}

fn call_hash(method: &str, args: &[Word]) -> Word {
    hash(&[&hash(method.as_bytes())[..4], args.as_flattened()].concat())
}

struct Decision {
    payer: Word,
    review: String,
    message: Word,
    permit: Option<Word>,
    wall_expires: u64,
    chain_deadline: Option<u64>,
}

impl Decision {
    fn parse(text: &str, now: u64) -> Result<Self> {
        if text.len() > 1024 || !text.is_ascii() {
            return Err(Denied);
        }
        let fields: Vec<_> = text.split(':').collect();
        let [
            kind,
            "31337",
            payer_text,
            genesis,
            token_text,
            escrow_text,
            sponsor_text,
            rest @ ..,
        ] = fields.as_slice()
        else {
            return Err(Denied);
        };
        let payer = address_word(payer_text)?;
        let token = address_word(token_text)?;
        let escrow = address_word(escrow_text)?;
        let sponsor = address_word(sponsor_text)?;
        fixed(genesis, 0)?;
        distinct(&[payer, token, escrow, sponsor])?;
        let mut review = format!(
            "Disposable local EVM · chain {CHAIN}\nGenesis {genesis}\nPayer {payer_text}\nToken {token_text}\nEscrow {escrow_text}\nGas sponsor {sponsor_text}\n"
        );

        let (message, permit, chain_deadline, wall_expires) = match (*kind, rest) {
            ("Bunker-local-pair-v1", [profile, challenge, expiry]) => {
                fixed(profile, 0)?;
                fixed(challenge, 0)?;
                writeln!(
                    review,
                    "Pair this payer with profile {profile}\nChallenge {challenge}\nNo payment or allowance."
                ).map_err(|_| Denied)?;
                let personal = format!("\x19Ethereum Signed Message:\n{}{text}", text.len());
                (hash(personal.as_bytes()), None, None, decimal(expiry)?)
            }
            (
                "Bunker-local-pay-v1",
                [
                    action,
                    id,
                    release,
                    p1,
                    p2,
                    p3,
                    rate,
                    hours,
                    nonce,
                    permit_nonce,
                    deadline,
                    expiry,
                ],
            ) => {
                let order = fixed(id, 0)?;
                let digest = fixed(release, 0)?;
                let providers = [address_word(p1)?, address_word(p2)?, address_word(p3)?];
                distinct(&[
                    payer,
                    token,
                    escrow,
                    sponsor,
                    providers[0],
                    providers[1],
                    providers[2],
                ])?;
                let rate: u128 = decimal(rate)?;
                let hours: u32 = decimal(hours)?;
                let nonce: u64 = decimal(nonce)?;
                let permit_nonce: u64 = decimal(permit_nonce)?;
                let deadline: u64 = decimal(deadline)?;
                if !(1..=CAP).contains(&rate) || hours > 8784 {
                    return Err(Denied);
                }
                let amount = rate * u128::from(hours) * 3;
                if amount > CAP {
                    return Err(Denied);
                }
                let call = match *action {
                    "reserve" if hours != 0 => call_hash(
                        "reserve(bytes32,bytes32,address,address[3],uint256,uint32)",
                        &[
                            order,
                            digest,
                            payer,
                            providers[0],
                            providers[1],
                            providers[2],
                            uint(rate),
                            uint(hours),
                        ],
                    ),
                    "extend" if hours != 0 => {
                        call_hash("extend(bytes32,uint32)", &[order, uint(hours)])
                    }
                    "activate" if hours == 0 && permit_nonce == 0 => {
                        call_hash("activate(bytes32)", &[order])
                    }
                    "refund" if hours == 0 && permit_nonce == 0 => {
                        call_hash("refund(bytes32)", &[order])
                    }
                    _ => return Err(Denied),
                };
                let authorization = typed(
                    "BunkerAgentEscrow",
                    "2",
                    escrow,
                    structure(
                        SPONSORED,
                        &[payer, sponsor, uint(nonce), uint(deadline), call],
                    ),
                );
                let permit = (amount != 0).then(|| {
                    typed(
                        "Bunker Token",
                        "1",
                        token,
                        structure(
                            PERMIT,
                            &[
                                payer,
                                escrow,
                                uint(amount),
                                uint(permit_nonce),
                                uint(deadline),
                            ],
                        ),
                    )
                });
                writeln!(
                    review,
                    "Action {action}\nOrder {id}\nRelease {release}\nProviders\n1 {p1}\n2 {p2}\n3 {p3}\n\
                     Per slot-hour {rate} BUNKER wei\nAdditional hours {hours}\n\
                     Charge {} BUNKER ({amount} wei)\nEscrow authorization nonce {nonce}\n\
                     Chain deadline {deadline} (Unix seconds)",
                    bunker(amount)
                ).map_err(|_| Denied)?;
                if permit.is_some() {
                    writeln!(
                        review,
                        "Permit escrow for exactly {amount} BUNKER wei, permit nonce {permit_nonce}"
                    )
                    .map_err(|_| Denied)?;
                }
                if *action != "reserve" {
                    review.push_str("The action selects the existing order by ID. Release and providers are context from the node.\n");
                }
                (authorization, permit, Some(deadline), decimal(expiry)?)
            }
            _ => return Err(Denied),
        };
        writeln!(review, "Review expires {wall_expires} (Unix seconds)").map_err(|_| Denied)?;
        let decision = Self {
            payer,
            review,
            message,
            permit,
            wall_expires,
            chain_deadline,
        };
        decision.fresh(now)?;
        Ok(decision)
    }

    fn fresh(&self, now: u64) -> Result<()> {
        if self.wall_expires <= now
            || self.wall_expires - now > 300
            || self
                .chain_deadline
                .is_some_and(|deadline| deadline <= now || deadline > LAST_UNIX)
        {
            return Err(Denied);
        }
        Ok(())
    }

    fn signed(&self, key: &SigningKey, now: u64) -> Result<String> {
        self.fresh(now)?;
        if account(key) != self.payer {
            return Err(Denied);
        }
        let mut bytes = Zeroizing::new([0u8; 130]);
        for (index, digest) in std::iter::once(self.message).chain(self.permit).enumerate() {
            let (signature, recovery) =
                key.sign_prehash_recoverable(&digest).map_err(|_| Denied)?;
            if recovery.is_x_reduced() {
                return Err(Denied);
            }
            let at = index * 65;
            bytes[at..at + 64].copy_from_slice(&signature.to_bytes());
            bytes[at + 64] = 27 + recovery.to_byte();
        }
        Ok(hex(&bytes[..if self.permit.is_some() { 130 } else { 65 }]))
    }
}

pub(super) fn sign(path: &str, text: &str) -> Result<String> {
    let fd = person()?;
    let request = Decision::parse(text, now()?)?;
    {
        let screen = terminal::Screen::open(fd)?;
        screen.say(&request.review)?;
        let mut answer = Zeroizing::new([0u8; 64]);
        let length = screen.words("Type approve to sign: ", &mut answer[..])?;
        if &answer[..length] != b"approve" {
            return Err(Denied);
        }
    }
    request.fresh(now()?)?;
    let entropy = kit_of(fd, path)?;
    let derived = key(&entropy)?;
    if account(derived.private_key()) != request.payer {
        return Err(Denied);
    }
    if request.permit.is_some() {
        request.fresh(now()?)?;
        let screen = terminal::Screen::open(fd)?;
        if typed_kit(&screen)?.is_none_or(|entered| entered[..] != entropy[..]) {
            return Err(Denied);
        }
    }
    request.signed(derived.private_key(), now()?)
}
