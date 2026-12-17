//! Deterministic fixture for the gas benchmarks: a recipient's schemeId 3 meta-address and its
//! options entry under schemeId 5 (ERC-KKKK and ERC-BBBB §2, both options), then one channel:
//! the schemeId 3 payment that opens it (counter 0) and its first memo (counter 1), each with
//! the one-time key that spends it.
//!
//! The keys and seeds are fixed demonstration values, so this prints REAL private keys for
//! the demonstration recipient. Never fund them anywhere but a local node.
use pqsa_channel::sap::{Match, NAME, SCHEME_ID, ScannerChannels};
use pqsa_channel::{sap, scheme3};
use pqsa_core::SenderState;
use serde_json::{Value, json};

fn prefixed_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn payment(
    (address, ephemeral_pub_key, metadata): ([u8; 20], Vec<u8>, Vec<u8>),
    scheme_id: u64,
    m: &Match,
    master: &sap::Master,
) -> Value {
    assert_eq!(
        address, m.stealth_address,
        "the scanner derives the announced address"
    );
    let key = sap::spend_key(master, m).expect("fixture spend key");
    json!({
        "scheme_id": scheme_id,
        "counter": u64::try_from(m.counter).expect("small counter"),
        "stealth_address": prefixed_hex(&address),
        "spend_key": prefixed_hex(sap::spend_key_bytes(&key)),
        "ephemeral_pub_key": prefixed_hex(&ephemeral_pub_key),
        "metadata": prefixed_hex(&metadata),
    })
}

fn main() {
    // The demonstration keygen seed, derived from a fixed master key.
    let seed = pqsa_core::keygen_seed(
        &[0x5a; 32],
        SCHEME_ID,
        NAME.as_bytes(),
        0,
        scheme3::KEYGEN_SEED_BYTES,
    )
    .expect("fixture keygen seed");
    let (meta, master, tracking) = scheme3::keygen(&seed).expect("fixture key generation");
    let options = scheme3::Options {
        channel: true,
        blob: true,
    };
    let entry = options.entry().expect("fixture entry");
    assert_eq!(scheme3::Options::read(&entry), options);
    let mut sender = SenderState::resume(&[0x5a; 32], 0);
    // Draw the next seed until one opens a channel. A rejected seed (about 2^-128) is never
    // reused.
    let (opening, mut channel) = loop {
        let seed = sender
            .draw_seed_untyped(SCHEME_ID, NAME, scheme3::OPENING_SEED_BYTES)
            .expect("fixture seed");
        match scheme3::open(&meta, &seed) {
            Err(pqsa_core::Error::SeedRejected) => continue,
            other => break other.expect("fixture opening"),
        }
    };
    let memo = channel
        .pay(0, None)
        .expect("fixture memo")
        .expect("counter 1 is inside the window");

    let scanner = scheme3::bind(&tracking, &meta).expect("fixture scanner binding");
    let mut book = ScannerChannels::default();
    let m0 = scheme3::admit(&mut book, &scanner, &opening).expect("the opening must scan");
    let m1 = book.match_memo(&memo).expect("the memo must scan");
    println!(
        "{}",
        json!({
            "name": "scheme5-demo",
            "scheme_id": SCHEME_ID,
            "base_scheme_id": scheme3::SCHEME_ID,
            "meta_address": prefixed_hex(&meta.to_bytes()),
            "registry_entry": prefixed_hex(&entry),
            "opening": payment(opening.to_bytes(), scheme3::SCHEME_ID, &m0, &master),
            "memo": payment(memo.to_bytes(), SCHEME_ID, &m1, &master),
        })
    );
}
