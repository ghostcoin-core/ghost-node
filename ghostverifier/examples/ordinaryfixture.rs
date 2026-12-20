//! Real ordinary proofs for competing uses of one synthetic opening. The
//! fixed secrets, notes and proving randomness are for these tests only.
use std::{env, fs, path::Path};

use ghost_proofs::ffi::coin_reveal_v2_to_bytes;
use ghost_proofs::*;

#[allow(dead_code)]
#[path = "rootfixture.rs"]
mod roots;

use roots::{COIN_VALUE, Inputs, OUT, RECIPIENT, empty_path};

fn coin(seed: u8, value: u128) -> SaltedCoinRemainder {
    SaltedCoinRemainder {
        s: [seed; 32],
        r: [seed + 1; 32],
        b: [seed + 2; 32],
        salt: [seed + 3; SALT_BYTES],
        v: amount_word(value),
    }
}

fn leaf(c: &SaltedCoinRemainder) -> [u8; 32] {
    let fingerprint = coin_fingerprint_v2(&c.s, &c.r, &c.b, &c.salt, &EMPTY_RULE);
    coin_commitment_v2(&fingerprint, &c.v)
}

fn main() {
    let arg = env::args().nth(1).expect("fixture directory");
    let dir = Path::new(&arg);
    let inputs = Inputs::read(&dir.join("request.bin"));
    let params = inputs.params();
    let fee = amount_value(&inputs.fee).unwrap();
    let original = coin(0x21, COIN_VALUE);

    // A claim has no public output. A full payment has zero remaining
    // value. All three statements must charge precisely the same marker.
    let mut marker = None;
    for (name, payment, seed) in [
        ("claim", 0, 0x31),
        ("partial", OUT, 0x41),
        ("full", COIN_VALUE - fee, 0x51),
    ] {
        let available = COIN_VALUE - fee - payment;
        let change = coin(seed, available);
        let mut path = empty_path();
        let opening = |c: &SaltedCoinRemainder, position, path| SaltedCoinOpening {
            s: c.s,
            r: c.r,
            b: c.b,
            salt: c.salt,
            v: c.v,
            position,
            path,
        };
        let prove = |input: &SaltedCoinOpening, remainder: &SaltedCoinRemainder, out, nonce: u8, file: &str| {
            let fingerprint = coin_fingerprint_v2(&input.s, &input.r, &input.b, &input.salt, &EMPTY_RULE);
            let root = merkle_root(
                Tree::Coin,
                &coin_commitment_v2(&fingerprint, &input.v),
                input.position,
                &input.path,
            );
            if input.position == 0 {
                assert_eq!(root, inputs.root);
            }
            let request = CoinRevealV2Request {
                root,
                recipient: if out == 0 { [0; 20] } else { RECIPIENT },
                out: amount_word(out),
                fee: inputs.fee,
                remainder_note: [nonce; NOTE_V3_BYTES],
                remainder_tag: [nonce; REMAINDER_TAG_BYTES],
            };
            let (tx, proof) = prove_coin_reveal_v2(
                &params,
                input,
                &InputRule::plain(),
                remainder,
                &EMPTY_RULE,
                &request,
                [nonce; 32],
            )
            .expect("honest ordinary proof");
            verify_coin_reveal_v2(&params, &tx, &proof).expect("ordinary verifier");
            assert_eq!(tx.remainder, leaf(remainder));
            let mut bytes = coin_reveal_v2_to_bytes(&tx).to_vec();
            bytes.extend_from_slice(proof.as_bytes());
            fs::write(dir.join(file), bytes).expect("write statement and proof");
            tx.marker
        };
        let charged = prove(&opening(&original, 0, path), &change, payment, seed, name);
        assert_eq!(*marker.get_or_insert(charged), charged);
        if available > fee {
            // Open exactly the new commitment, including its position and sibling.
            path[0] = leaf(&original);
            let next = prove(
                &opening(&change, 1, path),
                &coin(seed + 4, 0),
                available - fee,
                seed + 4,
                &format!("{name}-change"),
            );
            assert_ne!(next, charged);
        }
    }
}
