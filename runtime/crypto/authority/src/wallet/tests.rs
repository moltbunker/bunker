use super::*;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

const NOW: u64 = 1_800_000_000;
// First Ethereum address for the twelve-word all-zero BIP39 test vector.
const ADDRESS: &str = "0x9858effd232b4033e47d90003d41ec34ecaeda94";
const PERMIT_DIGEST: &str = "bb6682f438d3aba3fb24966b4468c1e312287133b9f0cf2f616c340af17c186d";

fn terms(action: &str) -> String {
    let head = format!(
        "31337:{ADDRESS}:0x{}:0x{}:0x{}:0x{}",
        "1".repeat(64),
        "2".repeat(40),
        "3".repeat(40),
        "4".repeat(40)
    );
    let order = format!("0x{}:0x{}", "5".repeat(64), "6".repeat(64));
    if action == "pair" {
        return format!("Bunker-local-pair-v1:{head}:{order}:1800000180");
    }
    let providers = format!(
        "0x{}:0x{}:0x{}",
        "7".repeat(40),
        "8".repeat(40),
        "9".repeat(40)
    );
    let counters = if matches!(action, "reserve" | "extend") {
        "2:7:3"
    } else {
        "0:7:0"
    };
    format!(
        "Bunker-local-pay-v1:{head}:{action}:{order}:{providers}:100000000000000000000:{counters}:1800000600:1800000180"
    )
}

#[test]
fn address_pin_and_kit_restore() {
    let entropy = [0; 16];
    let expected = address_word(ADDRESS).unwrap();
    assert_eq!(checked_address(&entropy, None).unwrap(), ADDRESS);
    assert_eq!(checked_address(&entropy, Some(expected)).unwrap(), ADDRESS);
    assert!(checked_address(&[7; 16], Some(expected)).is_err());
    let restored = kit::entropy(&kit::indexes(&entropy)).unwrap();
    assert_eq!(checked_address(&restored, Some(expected)).unwrap(), ADDRESS);
    assert!(address_word(&ADDRESS.to_ascii_uppercase()).is_err());
    assert!(address_word(&ADDRESS[2..]).is_err());
}

// Computed independently with Cast hash-message, calldata, abi-encode and keccak.
#[test]
fn typed_message_and_permit_vectors() {
    let key = key(&[0; 16]).unwrap();
    for (action, expected) in [
        (
            "pair",
            "4a55c1d2b3382139376130ad63c1608a452a8533e42a64d012e8a7772152f4d3",
        ),
        (
            "reserve",
            "745924da1291d55ea259ba3c3c484efdaf8e300c9566fcd52415f94e6bf93c4d",
        ),
        (
            "extend",
            "836d377d71b2f2360e1381fcde3d6a0d9d5590031ca7b32485ac0a353943bbee",
        ),
        (
            "activate",
            "7aaab1fb925193fd3daa9542ba11d860fc86667559f583c60161c4675d81599a",
        ),
        (
            "refund",
            "d9b68491a7b333c0b0fed132d541e753d6e448d900e95bc1de12b4ee9d6ec5db",
        ),
    ] {
        let request = Decision::parse(&terms(action), NOW).unwrap();
        assert_eq!(hex(&request.message), expected);
        let spending = matches!(action, "reserve" | "extend");
        if spending {
            assert_eq!(hex(&request.permit.unwrap()), PERMIT_DIGEST);
            assert!(
                request
                    .review
                    .contains("Charge 600 BUNKER (600000000000000000000 wei)")
            );
        } else {
            assert!(request.permit.is_none());
        }
        let result = request.signed(key.private_key(), NOW).unwrap();
        let mut bytes = vec![0; if spending { 130 } else { 65 }];
        decode_hex(&result, &mut bytes).unwrap();
        for (piece, digest) in bytes
            .chunks_exact(65)
            .zip(std::iter::once(request.message).chain(request.permit))
        {
            let signature = Signature::try_from(&piece[..64]).unwrap();
            assert!(matches!(piece[64], 27 | 28));
            let recovery = RecoveryId::from_byte(piece[64] - 27).unwrap();
            let recovered =
                VerifyingKey::recover_from_prehash(&digest, &signature, recovery).unwrap();
            assert_eq!(&recovered, key.private_key().verifying_key());
        }
    }
}

#[test]
fn refuse_untyped_changed_expired_or_noncanonical_terms() {
    let reserve = terms("reserve");
    let pair = terms("pair");
    let refund = terms("refund");
    for invalid in [
        "00".repeat(32),
        format!("{pair}:extra"),
        pair.replace("31337", "8453"),
        pair.replace("1800000180", "1800000000"),
        pair.replace("1800000180", "1800000301"),
        pair.replace("Bunker-local-pair-v1", "personal_sign"),
        reserve.replace("reserve", "approve"),
        reserve.replace("reserve", "activate"),
        reserve.replace("reserve", "reserve\n"),
        reserve.replace(&"8".repeat(40), &"7".repeat(40)),
        reserve.replace(&"4".repeat(40), &"2".repeat(40)),
        reserve.replace(&"5".repeat(64), &"0".repeat(64)),
        reserve.replace(":2:7:3:", ":8785:7:3:"),
        reserve.replace(":2:7:3:", ":0:7:3:"),
        reserve.replace(":2:7:3:", ":02:7:3:"),
        reserve.replace(":2:7:3:", ":2:+7:3:"),
        reserve.replace(":2:7:3:", ":2:7:03:"),
        reserve.replace("1800000600", "1800000000"),
        reserve.replace("1800000600", "253402300800"),
        reserve.replace("100000000000000000000", "0"),
        reserve.replace("100000000000000000000", &CAP.to_string()),
        reserve.replace("100000000000000000000", &u128::MAX.to_string()),
        refund.replace(":0:7:0:", ":0:7:1:"),
        refund.replace(":0:7:0:", ":1:7:0:"),
    ] {
        assert!(Decision::parse(&invalid, NOW).is_err());
    }
    let request = Decision::parse(&reserve, NOW).unwrap();
    assert!(
        request
            .signed(key(&[7; 16]).unwrap().private_key(), NOW)
            .is_err()
    );
    assert!(
        request
            .signed(key(&[0; 16]).unwrap().private_key(), NOW + 180)
            .is_err()
    );
    assert_eq!(bunker(1), "0.000000000000000001");
    assert_eq!(bunker(500_000_000_000_000_000), "0.5");
}
