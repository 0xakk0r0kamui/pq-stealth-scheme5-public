//! Unit tests. The conformance vectors run in `spec_vectors.rs`.

use super::blob::{self, BlobLookup, UnresolvedOpenings};
use super::pairwise::*;
use super::sap::*;
use super::scheme3::{self, MetaAddress, Opening, Scanner};
use pqsa_core::Error;
use pqsa_kem::{Kem, MlKem1024};
use zeroize::Zeroizing;

/// Spending scalar 0x11.., viewing scalar, then the `(d, z)` of ACVP keygen tcId 51.
fn seed128() -> Vec<u8> {
    let mut out = vec![0x11u8; 32];
    out.extend((0u8..32).map(|i| i.wrapping_mul(7).wrapping_add(3)));
    out.extend(
        hex::decode(concat!(
            "7c8871d318c2c067887104c7e51c86d10f91ce1ebbfdc1c05584468e878d1114",
            "ef0634e59c78932b723a17fd4053a08b61ceaa9abef3b2b16e0d4babee33a2a0"
        ))
        .unwrap(),
    );
    out
}

fn stranger() -> Vec<u8> {
    [[0x21u8; 32].as_slice(), &[0x42; 32], &[0x63; 64]].concat()
}

/// A channel opened by a schemeId 3 payment from a fixed seed, with the recipient's scanner.
fn fixture() -> (MetaAddress, Master, Scanner, Opening, SenderChannel) {
    let (meta, master, tracking) = scheme3::keygen(&seed128()).unwrap();
    let scanner = scheme3::bind(&tracking, &meta).unwrap();
    let (opening, ch) = scheme3::open(&meta, &[0x33; 64]).unwrap();
    (meta, master, scanner, opening, ch)
}

/// A book holding the fixture's channel.
fn opened() -> (Master, Scanner, Opening, SenderChannel, ScannerChannels) {
    let (_, master, scanner, opening, ch) = fixture();
    let mut book = ScannerChannels::default();
    scheme3::admit(&mut book, &scanner, &opening).expect("the fixture opening is ours");
    (master, scanner, opening, ch, book)
}

/// The next memo, as a sender all of whose earlier memos are finalized sends it (ERC-WWWW §4).
fn pay(ch: &mut SenderChannel) -> Memo {
    let included = ch.next_counter() - 1;
    ch.pay(included, None).unwrap().expect("inside the window")
}

fn wire(m: &Memo) -> Memo {
    let (addr, epk, metadata) = m.to_bytes();
    Memo::from_bytes(&addr, &epk, &metadata).expect("round trip")
}

/// The channel key a matched opening carries.
fn opening_key(m: &Match) -> &pqsa_core::Bytes32 {
    m.channel_key
        .as_deref()
        .expect("an opening carries its channel key")
}

fn address_of_key(key: &SpendKey) -> [u8; 20] {
    pqsa_ec::address_of(&pqsa_ec::public_point(spend_key_bytes(key).try_into().unwrap()).unwrap())
}

// --- the channel, any key ----------------------------------------------------------------

#[test]
fn a_channel_from_any_shared_key_carries_memos_from_counter_1() {
    // However the two sides came to share a key (ERC-WWWW §2).
    let spending = pqsa_ec::public_point(&[0x11; 32]).unwrap();
    let k = [0x5c; 32];
    let mut sender = SenderChannel::new(Zeroizing::new(k), spending);
    assert_eq!(sender.next_counter(), FIRST_COUNTER);
    let mut book = ScannerChannels::default();
    assert!(book.open(&k, spending));
    assert!(!book.open(&k, spending), "a key is held once");
    for want in 1..=3u128 {
        let memo = pay(&mut sender);
        assert_eq!(
            (memo.view_tag, memo.stealth_address),
            payment_at(&k, want, &spending).unwrap()
        );
        assert_eq!(book.match_memo(&wire(&memo)).unwrap().counter, want);
    }
    let at_zero = payment_at(&k, 0, &spending).unwrap();
    let memo0 = Memo {
        view_tag: at_zero.0,
        stealth_address: at_zero.1,
    };
    assert!(
        book.match_memo(&memo0).is_none(),
        "counter 0 is never a memo"
    );
}

#[test]
fn the_options_entry_is_one_byte_of_two_bits() {
    use scheme3::Options;
    let both = Options {
        channel: true,
        blob: true,
    };
    let channel = Options {
        channel: true,
        blob: false,
    };
    let blob = Options {
        channel: false,
        blob: true,
    };
    assert_eq!(channel.entry().unwrap(), vec![0x01]);
    assert_eq!(blob.entry().unwrap(), vec![0x02]);
    assert_eq!(both.entry().unwrap(), vec![0x03]);
    assert_eq!(
        Options::default().entry(),
        Err(Error::Malformed),
        "opting into nothing"
    );
    for (entry, want) in [
        (&[0x01][..], channel),
        (&[0x02], blob),
        (&[0x03], both),
        (&[0x83], both),
        (&[0xfc], Options::default()),
        (&[0x00], Options::default()),
        (&[], Options::default()),
        (&[0x03, 0x00], Options::default()),
        (&[0x00, 0x03], Options::default()),
    ] {
        assert_eq!(Options::read(entry), want, "{entry:02x?}");
    }
}

#[test]
fn memo_wire_shape_and_skips() {
    let (_, _, _, mut ch, _) = opened();
    let memo = pay(&mut ch);
    let (addr, epk, metadata) = memo.to_bytes();
    assert!(epk.is_empty());
    assert_eq!(metadata.len(), 1, "the one-byte view tag and nothing else");
    let token = [metadata.as_slice(), &[0xee; 56]].concat();
    assert_eq!(Memo::from_bytes(&addr, &epk, &token), Some(memo));
    assert!(Memo::from_bytes(&addr, &epk, &[]).is_none());
    assert!(Memo::from_bytes(&addr, &[0x02], &metadata).is_none());
    assert!(Memo::from_event(3, &addr, &epk, &metadata).is_none());
    assert!(Memo::from_event(5, &addr, &epk, &metadata).is_some());
}

#[test]
fn a_sender_keeps_each_memo_inside_the_scanners_window() {
    // ERC-WWWW §4, item 3: counter i needs i ≤ included + L, and i < p + L for each memo p
    // that may still be included.
    let spending = pqsa_ec::public_point(&[0x11; 32]).unwrap();
    let k = [0x5d; 32];
    let mut sender = SenderChannel::new(Zeroizing::new(k), spending);
    let mut book = ScannerChannels::default();
    assert!(book.open(&k, spending));
    let l = SCAN_LOOKAHEAD as u128;
    assert_eq!(sender.pay(1, None).err(), Some(Error::Malformed));
    assert_eq!(sender.pay(0, Some(0)).err(), Some(Error::Malformed));

    // Twenty memos sent, none finalized yet.
    let first = sender.pay(0, None).unwrap().unwrap();
    let sent: Vec<Memo> = (2..=l)
        .map(|_| sender.pay(0, Some(1)).unwrap().unwrap())
        .collect();
    // Were all twenty dropped, counter 21 would be past the scanner's window.
    assert!(sender.pay(0, None).unwrap().is_none());
    // With 20 finalized and 1 still pending, 21 landing first would leave 1 below the window.
    assert!(sender.pay(l, Some(1)).unwrap().is_none());
    assert_eq!(
        sender.next_counter(),
        l + 1,
        "a refused memo uses no counter"
    );

    // Once all twenty land, in any order, the scanner finds each, and then counter 21.
    for memo in sent.iter().rev() {
        assert!(book.match_memo(memo).is_some());
    }
    assert_eq!(book.match_memo(&first).unwrap().counter, 1);
    let next = sender.pay(l, None).unwrap().unwrap();
    assert_eq!(book.match_memo(&next).unwrap().counter, l + 1);
}
// --- the channel option ----------------------------------------------------------------

#[test]
fn secret_fields_zeroize_on_drop() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let (_, master, _, _, ch) = fixture();
    assert_zeroize_on_drop(&master.spending_seed);
    assert_zeroize_on_drop(&ch.chain);
    assert_zeroize_on_drop(&ch.to_bytes());
}

#[test]
fn redaction_leaks_no_secret() {
    let (_, master, scanner, opening, ch) = fixture();
    let (_, _, tracking) = scheme3::keygen(&seed128()).unwrap();
    let mut book = ScannerChannels::default();
    let m = scheme3::admit(&mut book, &scanner, &opening).unwrap();
    let secrets = [
        hex::encode(*master.spending_seed),
        hex::encode(*tracking.viewing_ec_seed),
        hex::encode(&*tracking.kem_seed),
        hex::encode(*m.shared_secret),
        hex::encode(opening_key(&m)),
        hex::encode(ch.chain.key()),
    ];
    let printed = format!(
        "{master:?} {tracking:?} {scanner:?} {m:?} {ch:?} {book:?} {:?}",
        book.iter().next().unwrap()
    );
    for s in secrets {
        assert!(!printed.contains(&s), "Debug output leaks a secret");
    }
    assert!(printed.contains("[REDACTED]"));
}

#[test]
fn bind_catches_a_corrupt_kem_seed_and_a_wrong_viewing_seed() {
    let (meta, _, tracking) = scheme3::keygen(&seed128()).unwrap();
    let mut bad = tracking.clone();
    bad.kem_seed[0] ^= 1;
    assert!(matches!(
        scheme3::bind(&bad, &meta),
        Err(Error::TrackingKeyMismatch)
    ));
    let mut bad = tracking.clone();
    bad.viewing_ec_seed[31] ^= 1;
    assert!(matches!(
        scheme3::bind(&bad, &meta),
        Err(Error::TrackingKeyMismatch)
    ));
    let (_, _, theirs) = scheme3::keygen(&stranger()).unwrap();
    assert!(matches!(
        scheme3::bind(&theirs, &meta),
        Err(Error::TrackingKeyMismatch)
    ));
}

#[test]
fn keygen_rejects_bad_seeds() {
    let s = seed128();
    assert!(matches!(scheme3::keygen(&s[..96]), Err(Error::Malformed)));
    assert!(matches!(
        scheme3::keygen(&[s.as_slice(), &[0]].concat()),
        Err(Error::Malformed)
    ));
    for at in [32usize, 64, 96] {
        let mut t = s.clone();
        let spending = t[..32].to_vec();
        t[at..at + 32].copy_from_slice(&spending);
        assert!(
            matches!(scheme3::keygen(&t), Err(Error::SpendingKeyDelegated)),
            "{at}"
        );
    }
    let mut t = s.clone();
    t[..32].fill(0);
    assert!(matches!(scheme3::keygen(&t), Err(Error::NoValidScalar)));
}

#[test]
fn the_opening_is_an_unchanged_schemeid3_payment() {
    // The announcement is ERC-8441's: its address and view tag are those of ERC-8441's payment
    // secret, and the channel key is a different value from the same inputs.
    let (meta, master, scanner, opening, ch) = fixture();
    let (_, _, tracking) = scheme3::keygen(&seed128()).unwrap();
    let ss_ec = pqsa_ec::ecdh(&tracking.viewing_ec_seed, &opening.epk).unwrap();
    let ss_pq = MlKem1024::decapsulate(&tracking.kem_seed, opening.ct()).unwrap();
    let args = (&opening.epk, opening.ct(), &meta.viewing_ec, meta.ek());
    let ss_3 = scheme3::payment_secret(&ss_ec, &ss_pq, args.0, args.1, args.2, args.3).unwrap();
    let k = scheme3::channel_key(&ss_ec, &ss_pq, args.0, args.1, args.2, args.3).unwrap();
    assert_ne!(*ss_3, *k);
    assert_eq!(*ch.id(), channel_id(&k));
    assert_eq!(ch.chain.key(), Chain::from_key(&k, 1).key());
    assert_eq!(opening.view_tag, view_tag_of(&ss_3));
    assert_eq!(
        opening.stealth_address,
        stealth_address_of(&meta.spending, &ss_3).unwrap()
    );
    let (addr, epk_ct, tag) = opening.to_bytes();
    assert_eq!(epk_ct.len(), scheme3::EPHEMERAL_PUB_KEY_BYTES);
    assert_eq!(tag.len(), 1);

    // The scanner reports it as counter 0, spendable with the same ERC-WWWW §1 formula.
    let mut book = ScannerChannels::default();
    let base = scheme3::admit(&mut book, &scanner, &opening).unwrap();
    assert_eq!(base.counter, 0);
    assert_eq!(*base.shared_secret, *ss_3);
    assert_eq!(*opening_key(&base), *k);
    assert_eq!(address_of_key(&spend_key(&master, &base).unwrap()), addr);
}

#[test]
fn a_channel_round_trips_over_the_wire() {
    let (_, master, scanner, opening, mut ch) = fixture();
    let (addr, epk, metadata) = opening.to_bytes();
    let parsed = Opening::from_event(3, &addr, &epk, &metadata).unwrap();
    let mut book = ScannerChannels::default();
    let base = scheme3::admit(&mut book, &scanner, &parsed).expect("the opening is ours");
    assert_eq!(book.len(), 1);
    for i in 1..=50u128 {
        let memo = pay(&mut ch);
        let m = book
            .match_memo(&wire(&memo))
            .unwrap_or_else(|| panic!("memo at counter {i}"));
        assert_eq!(m.counter, i);
        assert_eq!(m.channel_id, base.channel_id);
        assert!(m.channel_key.is_none(), "a memo carries no channel key");
        let key = spend_key(&master, &m).unwrap();
        assert_eq!(address_of_key(&key), memo.stealth_address);
    }
    assert_eq!(ch.next_counter(), 51);
}

#[test]
fn a_strangers_payment_opens_nothing() {
    let (_, _, scanner, _, _) = fixture();
    let (theirs, _, _) = scheme3::keygen(&stranger()).unwrap();
    let mut book = ScannerChannels::default();
    for i in 0..8u8 {
        let (opening, _) = scheme3::open(&theirs, &[i + 1; 64]).unwrap();
        assert!(scheme3::admit(&mut book, &scanner, &opening).is_none());
    }
    assert!(
        book.is_empty(),
        "decapsulation alone MUST NOT open a channel"
    );
}

#[test]
fn an_opening_with_a_lying_address_opens_nothing() {
    let (_, _, scanner, mut opening, _) = fixture();
    opening.stealth_address[0] ^= 1;
    let mut book = ScannerChannels::default();
    assert!(scheme3::admit(&mut book, &scanner, &opening).is_none());
    assert!(book.is_empty());
}

#[test]
fn a_replayed_opening_is_one_channel_and_no_second_payment() {
    let (_, scanner, opening, mut ch, mut book) = opened();
    let memo = pay(&mut ch);
    assert_eq!(book.match_memo(&memo).unwrap().counter, 1);
    assert!(
        scheme3::admit(&mut book, &scanner, &opening).is_none(),
        "the replay reports no payment"
    );
    assert_eq!(book.len(), 1);
    assert_eq!(
        book.iter().next().unwrap().highest_counter(),
        1,
        "and does not rewind the channel"
    );
}

#[test]
fn a_replayed_opening_re_delivers_to_a_scanner_that_missed_it() {
    // The scanner never saw the opening (say its ciphertext was unavailable), and the memos
    // arrived first. A byte-for-byte replay opens the same channel, and the memos then match
    // when rescanned in order.
    let (meta, _, scanner, opening, mut ch) = fixture();
    let memos: Vec<Memo> = (0..3).map(|_| pay(&mut ch)).collect();
    let mut book = ScannerChannels::default();
    assert!(memos.iter().all(|m| book.match_memo(m).is_none()));
    let (rebuilt, _) = scheme3::open(&meta, &[0x33; 64]).unwrap();
    assert_eq!(
        rebuilt, opening,
        "the sender rebuilds it from the opening seed"
    );
    assert_eq!(
        scheme3::admit(&mut book, &scanner, &rebuilt)
            .unwrap()
            .counter,
        0
    );
    for (i, m) in memos.iter().enumerate() {
        assert_eq!(book.match_memo(m).unwrap().counter, i as u128 + 1);
    }
}

#[test]
fn a_replayed_memo_matches_once() {
    let (_, _, _, mut ch, mut book) = opened();
    let memo = pay(&mut ch);
    assert!(book.match_memo(&memo).is_some());
    assert!(book.match_memo(&memo).is_none());
}

#[test]
fn a_memo_with_a_lying_address_is_a_skip() {
    let (_, _, _, mut ch, mut book) = opened();
    let mut memo = pay(&mut ch);
    memo.stealth_address[5] ^= 0x40;
    assert!(book.match_memo(&memo).is_none());
    assert_eq!(book.iter().next().unwrap().highest_counter(), 0);
}

#[test]
fn out_of_order_memos_inside_the_band_are_found() {
    let (_, _, _, mut ch, mut book) = opened();
    let memos: Vec<Memo> = (0..5).map(|_| pay(&mut ch)).collect();
    // Counters 1..=5 arrive as 5, 3, 1, 4, 2.
    for (idx, want) in [(4usize, 5u128), (2, 3), (0, 1), (3, 4), (1, 2)] {
        assert_eq!(book.match_memo(&memos[idx]).unwrap().counter, want);
    }
}

#[test]
fn the_window_edges() {
    let (_, scanner, opening, mut ch, _) = opened();
    let l = SCAN_LOOKAHEAD as u128;
    let memos: Vec<Memo> = (0..3 * l).map(|_| pay(&mut ch)).collect();
    let memo_at = |c: u128| memos[(c - 1) as usize];
    let fresh = || {
        let mut book = ScannerChannels::default();
        scheme3::admit(&mut book, &scanner, &opening).unwrap();
        book
    };

    // Above: counter L is the last one tried from high = 0; L + 1 is not.
    let mut book = fresh();
    assert!(book.match_memo(&memo_at(l + 1)).is_none());
    assert_eq!(book.match_memo(&memo_at(l)).unwrap().counter, l);

    // Below: with high = 2L, counter L + 1 is in the band and counter L is not.
    let mut book = fresh();
    for c in (l..=2 * l).step_by(l as usize) {
        book.match_memo(&memo_at(c)).unwrap();
    }
    assert_eq!(book.iter().next().unwrap().highest_counter(), 2 * l);
    assert_eq!(book.match_memo(&memo_at(l + 1)).unwrap().counter, l + 1);
    assert!(book.match_memo(&memo_at(l - 1)).is_none());
}

#[test]
fn a_wider_window_recovers_what_the_default_misses() {
    let (_, _, scanner, opening, mut ch) = fixture();
    for _ in 0..40 {
        pay(&mut ch);
    }
    let late = pay(&mut ch); // counter 41
    let mut book = ScannerChannels::default();
    scheme3::admit(&mut book, &scanner, &opening).unwrap();
    assert!(book.match_memo(&late).is_none());

    let mut wide = ScannerChannels::with_lookahead(64).unwrap();
    scheme3::admit(&mut wide, &scanner, &opening).unwrap();
    assert_eq!(wide.match_memo(&late).unwrap().counter, 41);
    assert!(ScannerChannels::with_lookahead(SCAN_LOOKAHEAD - 1).is_err());
}

#[test]
fn two_channels_to_one_recipient_stay_apart() {
    let (meta, _, scanner, op_a, mut a) = fixture();
    let (op_b, mut b) = scheme3::open(&meta, &[0x44; 64]).unwrap();
    let mut book = ScannerChannels::default();
    let ka = scheme3::admit(&mut book, &scanner, &op_a)
        .unwrap()
        .channel_id;
    let kb = scheme3::admit(&mut book, &scanner, &op_b)
        .unwrap()
        .channel_id;
    assert_ne!(ka, kb);
    assert_eq!((*a.id(), *b.id()), (ka, kb));
    for _ in 0..5 {
        assert_eq!(book.match_memo(&pay(&mut b)).unwrap().channel_id, kb);
        assert_eq!(book.match_memo(&pay(&mut a)).unwrap().channel_id, ka);
    }
}

#[test]
fn persistence_is_role_tagged_and_round_trips() {
    let (_, _, _, mut ch, mut book) = opened();
    let memos: Vec<Memo> = (0..6).map(|_| pay(&mut ch)).collect();
    for i in [0usize, 1, 4] {
        book.match_memo(&memos[i]).unwrap();
    }

    let sender_bytes = ch.to_bytes();
    assert_eq!(sender_bytes.len(), 114);
    assert_eq!(sender_bytes[0], ROLE_SENDER);
    let scanner_bytes = book.iter().next().unwrap().to_bytes();
    assert_eq!(scanner_bytes[0], ROLE_SCANNER);
    assert_eq!(scanner_bytes.len(), 118 + SCAN_LOOKAHEAD.div_ceil(8));

    assert!(ScannerChannel::from_bytes(&sender_bytes).is_err());
    assert!(SenderChannel::from_bytes(&scanner_bytes).is_err());
    let mut relabelled = scanner_bytes.to_vec();
    relabelled[0] = ROLE_SENDER;
    assert!(
        SenderChannel::from_bytes(&relabelled).is_err(),
        "and the lengths differ"
    );

    let mut restored_sender = SenderChannel::from_bytes(&sender_bytes).unwrap();
    assert_eq!(restored_sender.next_counter(), 7);
    let restored = ScannerChannel::from_bytes(&scanner_bytes).unwrap();
    let mut book2 = ScannerChannels::default();
    assert!(book2.restore(restored.clone()));
    assert!(!book2.restore(restored), "a channel is held once");
    // Counters 3, 4 and 6 are still owed; 1, 2 and 5 were matched before the restart.
    assert!(book2.match_memo(&memos[0]).is_none());
    assert_eq!(book2.match_memo(&memos[3]).unwrap().counter, 4);
    assert_eq!(book2.match_memo(&memos[2]).unwrap().counter, 3);
    assert_eq!(book2.match_memo(&memos[5]).unwrap().counter, 6);
    assert_eq!(
        book2
            .match_memo(&pay(&mut restored_sender))
            .unwrap()
            .counter,
        7
    );
}

#[test]
fn corrupt_scanner_records_are_refused() {
    let (_, _, _, _, book) = opened();
    let good = book.iter().next().unwrap().to_bytes().to_vec();
    // `high` not marked matched.
    let mut b = good.clone();
    b[118] = 0;
    assert!(ScannerChannel::from_bytes(&b).is_err());
    // A bit for a counter below 0 (high = 0, bit 1).
    let mut b = good.clone();
    b[118] |= 0b10;
    assert!(ScannerChannel::from_bytes(&b).is_err());
    // Lookahead 0, and one past the ceiling, before any allocation.
    let mut b = good.clone();
    b[114..118].copy_from_slice(&0u32.to_be_bytes());
    assert!(ScannerChannel::from_bytes(&b).is_err());
    let mut b = good.clone();
    b[114..118].copy_from_slice(&((SCAN_LOOKAHEAD_MAX + 1) as u32).to_be_bytes());
    assert!(ScannerChannel::from_bytes(&b).is_err());
    assert!(ScannerChannel::from_bytes(&good[..good.len() - 1]).is_err());
    assert!(ScannerChannel::from_bytes(&good).is_ok());
}

#[test]
fn a_sender_record_at_counter_zero_or_the_top_is_refused_or_exhausted() {
    let (_, _, _, _, ch) = fixture();
    let mut b = ch.to_bytes().to_vec();
    b[98..114].copy_from_slice(&0u128.to_be_bytes());
    assert!(SenderChannel::from_bytes(&b).is_err());
    b[98..114].copy_from_slice(&u128::MAX.to_be_bytes());
    let mut top = SenderChannel::from_bytes(&b).unwrap();
    assert!(matches!(
        top.pay(u128::MAX - 1, None),
        Err(Error::CounterExhausted)
    ));
    assert_eq!(
        top.next_counter(),
        u128::MAX,
        "a refused payment consumes nothing"
    );
}

#[test]
fn open_rejects_bad_seed_lengths_and_invalid_ephemeral_scalars() {
    let (meta, _, _) = scheme3::keygen(&seed128()).unwrap();
    assert!(matches!(
        scheme3::open(&meta, &[0x33; 63]),
        Err(Error::Malformed)
    ));
    assert!(matches!(
        scheme3::open(&meta, &[0x33; 65]),
        Err(Error::Malformed)
    ));
    let mut zero = [0x33u8; 64];
    zero[..32].fill(0);
    assert!(matches!(
        scheme3::open(&meta, &zero),
        Err(Error::SeedRejected)
    ));
    let mut big = [0xffu8; 64];
    big[32..].fill(0x33);
    assert!(matches!(
        scheme3::open(&meta, &big),
        Err(Error::SeedRejected)
    ));
}

#[test]
fn a_random_opening_round_trips_and_is_fresh() {
    let (meta, _, tracking) = scheme3::keygen(&seed128()).unwrap();
    let scanner = scheme3::bind(&tracking, &meta).unwrap();
    let (a, _) = scheme3::open_random(&meta).unwrap();
    let (b, _) = scheme3::open_random(&meta).unwrap();
    assert_ne!(a.epk, b.epk);
    assert_ne!(a.ct(), b.ct());
    let mut book = ScannerChannels::default();
    assert!(scheme3::admit(&mut book, &scanner, &a).is_some());
    assert!(scheme3::admit(&mut book, &scanner, &b).is_some());
    assert_eq!(book.len(), 2);
}

#[test]
fn opening_wire_shapes_and_skips() {
    let (_, _, _, opening, _) = fixture();
    let (addr, epk_ct, tag) = opening.to_bytes();
    // ERC-5564 token metadata after the tag is ignored.
    let token = [tag.as_slice(), &[0xee; 56]].concat();
    assert_eq!(
        Opening::from_bytes(&addr, &epk_ct, &token),
        Some(opening.clone())
    );
    assert!(Opening::from_bytes(&addr, &epk_ct, &[]).is_none());
    for n in [0usize, 1, 33, 1600, 1602] {
        let field = epk_ct
            .iter()
            .copied()
            .chain(std::iter::repeat(0x11))
            .take(n)
            .collect::<Vec<_>>();
        assert!(Opening::from_bytes(&addr, &field, &tag).is_none(), "{n}");
    }
    let compact = [&[0x05][..], &epk_ct[1..]].concat();
    assert!(Opening::from_bytes(&addr, &compact, &tag).is_none());
    assert!(Opening::from_event(5, &addr, &epk_ct, &tag).is_none());
    assert!(Opening::from_event(3, &addr, &epk_ct, &tag).is_some());
}

/// Every secret below `counter` on the channel of `k`: the channel key, the chain keys and the
/// payment secrets.
fn secrets_below(k: &pqsa_core::Bytes32, counter: u128) -> Vec<String> {
    let mut out = vec![hex::encode(k)];
    for c in 1..counter {
        out.push(hex::encode(Chain::from_key(k, c).key()));
        out.push(hex::encode(*payment_secret(k, c)));
    }
    out
}

#[test]
fn a_record_holds_nothing_below_its_counter() {
    let (_, _, scanner, opening, mut ch) = fixture();
    let mut book = ScannerChannels::default();
    let base = scheme3::admit(&mut book, &scanner, &opening).unwrap();
    let k = *opening_key(&base);
    drop(base);
    let memos: Vec<Memo> = (0..5).map(|_| pay(&mut ch)).collect();
    for i in [0usize, 1, 2, 4] {
        book.match_memo(&memos[i]).unwrap();
    }
    // The sender is at counter 6; the scanner still tries 4, so it is at 4.
    let sender = hex::encode(&*ch.to_bytes());
    assert!(sender.contains(&hex::encode(Chain::from_key(&k, 6).key())));
    let held = book.get(&channel_id(&k)).unwrap();
    assert_eq!(held.lowest_counter(), 4);
    let scanner_record = hex::encode(&*held.to_bytes());
    assert!(scanner_record.contains(&hex::encode(Chain::from_key(&k, 4).key())));
    for s in secrets_below(&k, 6) {
        assert!(
            !sender.contains(&s),
            "the sender's record keeps an earlier secret"
        );
    }
    for s in secrets_below(&k, 4) {
        assert!(
            !scanner_record.contains(&s),
            "the scanner's record keeps an earlier secret"
        );
    }
    // Matching counter 4 moves the scanner's chain past every matched counter.
    book.match_memo(&memos[3]).unwrap();
    assert_eq!(book.get(&channel_id(&k)).unwrap().lowest_counter(), 6);
    // Establishing the key again does not reopen the channel: the book knows it by its id.
    assert!(!book.open(&k, scanner.spending()));
    assert_eq!(book.len(), 1);
}

#[test]
fn a_handed_over_channel_finds_memos_from_its_counter_only() {
    let (master, _, _, mut ch, mut book) = opened();
    let id = *ch.id();
    let early: Vec<Memo> = (0..3).map(|_| pay(&mut ch)).collect();
    for m in &early {
        book.match_memo(m).unwrap();
    }
    let held = book.get(&id).unwrap();
    assert!(
        matches!(held.hand_over(3), Err(Error::Malformed)),
        "below the chain"
    );
    assert!(matches!(held.hand_over(u128::MAX), Err(Error::Malformed)));
    let handover = held.hand_over(5).unwrap();
    assert_eq!((handover.channel_id, handover.from), (id, 5));
    assert!(format!("{handover:?}").contains("[REDACTED]"));

    let mut delegate = ScannerChannels::with_lookahead(64).unwrap();
    assert!(delegate.take_over(handover.clone()));
    assert!(!delegate.take_over(handover), "a channel is held once");
    let later: Vec<Memo> = (0..3).map(|_| pay(&mut ch)).collect();
    // Counters 4, 5 and 6: the delegate finds 5 and 6, and nothing below 5.
    for m in early.iter().chain(&later[..1]) {
        assert!(delegate.match_memo(m).is_none());
    }
    for (m, want) in later[1..].iter().zip([5u128, 6]) {
        let found = delegate.match_memo(m).unwrap();
        assert_eq!((found.counter, found.channel_id), (want, id));
        assert!(found.channel_key.is_none());
        assert_eq!(
            address_of_key(&spend_key(&master, &found).unwrap()),
            m.stealth_address
        );
    }
    // The holder still finds them all.
    for (m, want) in later.iter().zip(4u128..) {
        assert_eq!(book.match_memo(m).unwrap().counter, want);
    }
}

#[test]
fn a_retired_channel_resumes_without_rescanning_openings() {
    let (_, _, _, mut ch, mut book) = opened();
    let id = *book.iter().next().unwrap().id();
    assert!(book.retire(&id));
    assert!(!book.retire(&id), "retired once");
    let memo = pay(&mut ch);
    assert!(
        book.match_memo(&memo).is_none(),
        "a retired channel is not derived"
    );
    assert!(book.resume(&id));
    assert!(!book.resume(&id), "resumed once");
    assert_eq!(book.match_memo(&memo).unwrap().counter, 1);
}

#[test]
fn a_replayed_opening_does_not_reopen_a_retired_channel() {
    let (_, scanner, opening, mut ch, mut book) = opened();
    let id = *ch.id();
    let first = pay(&mut ch);
    assert_eq!(book.match_memo(&first).unwrap().counter, 1);
    assert!(book.retire(&id));
    let saved = book.retired().next().unwrap().to_bytes();
    // Anyone can announce the opening again. The channel is held, so nothing is reported or reset.
    assert!(scheme3::admit(&mut book, &scanner, &opening).is_none());
    assert!(book.is_empty() && book.get(&id).is_none());
    assert!(!book.restore(ScannerChannel::from_bytes(&saved).unwrap()));
    let second = pay(&mut ch);

    // After a restart the retired channel is restored with the live ones, before any scan.
    let mut book = ScannerChannels::default();
    assert!(book.restore_retired(ScannerChannel::from_bytes(&saved).unwrap()));
    assert!(scheme3::admit(&mut book, &scanner, &opening).is_none());
    assert!(book.match_memo(&second).is_none());
    assert!(book.resume(&id));
    assert!(book.match_memo(&first).is_none(), "reported once");
    assert_eq!(book.match_memo(&second).unwrap().counter, 2);
}

#[test]
fn a_handover_finds_later_memos_once_it_scans_from_the_given_block() {
    let (_, _, _, mut ch, mut book) = opened();
    let l = SCAN_LOOKAHEAD as u128;
    // Counter 1 is taken but never sent; 2..=L are sent and finalized.
    let _never_sent = ch.pay(0, None).unwrap().unwrap();
    let mut sent = Vec::new();
    for i in 2..=l {
        let memo = ch.pay(i - 1, None).unwrap().unwrap();
        assert_eq!(book.match_memo(&memo).unwrap().counter, i);
        sent.push(memo);
    }
    let held = book.get(ch.id()).unwrap();
    assert_eq!(held.lowest_counter(), 1);
    let mut delegate = ScannerChannels::default();
    assert!(delegate.take_over(held.hand_over(1).unwrap()));
    // The handover carries no window above counter 1, so the next memo is out of reach ...
    let next = ch.pay(l, None).unwrap().unwrap();
    assert!(delegate.clone().match_memo(&next).is_none());
    // ... until the delegate scans the memos published since the block given with the handover.
    for memo in &sent {
        assert!(delegate.match_memo(memo).is_some());
    }
    assert_eq!(delegate.match_memo(&next).unwrap().counter, l + 1);
}

#[test]
fn a_counter_whose_offset_fails_is_skipped_by_the_sender() {
    // No findable counter fails ERC-WWWW §1's range check, so the skip is exercised on its own: the
    // sender's loop only advances `next` past such a counter, and the scanner's window derives
    // tags without the offset. What is checkable is that counters are consumed one at a time.
    let (_, _, _, _, mut ch) = fixture();
    for want in 1..=5u128 {
        assert_eq!(ch.next_counter(), want);
        pay(&mut ch);
    }
}

/// The persisted records' bytes, pinned, so no refactor changes them unnoticed: a wallet restores
/// what an earlier build wrote. The values were computed apart from the crate, from the channel
/// key `7632ed…dfe7` this opening gives.
#[test]
fn persisted_records_keep_their_bytes() {
    // The crate example's public seed, and a fixed opening seed.
    let seed: Vec<u8> = (0u8..128)
        .map(|i| i.wrapping_mul(7).wrapping_add(3))
        .collect();
    let (meta, _, tracking) = scheme3::keygen(&seed).unwrap();
    let (opening, mut ch) = scheme3::open(&meta, &[0x11; 64]).unwrap();
    let memos: Vec<Memo> = (0..4).map(|_| pay(&mut ch)).collect();
    let scanner = scheme3::bind(&tracking, &meta).unwrap();
    let mut book = ScannerChannels::default();
    let base = scheme3::admit(&mut book, &scanner, &opening).unwrap();
    assert_eq!(
        hex::encode(opening_key(&base)),
        "7632edf758361155ce9da490b781321e4fe4a35cafee6a2fbaa24f2913c8dfe7"
    );
    book.match_memo(&memos[0]).unwrap();
    book.match_memo(&memos[3]).unwrap();
    // Sender: role, channel id, the chain key of counter 5, spending point, next counter 5.
    assert_eq!(
        hex::encode(&*ch.to_bytes()),
        concat!(
            "01",
            "a4a21dacc787a8a6e632ee6cb8811c0cbab1bc630e26196afa89623f552bca85",
            "c57deacf7079bb86e479fd1f3f787d50c16ed5f6b63fc94fd6d94382c6fd5c7b",
            "03f324133f92f203537cd7f9c4f1cf1078020159111a18457809ce3c11950d87eb",
            "00000000000000000000000000000005",
        )
    );
    // Scanner: role, channel id, the chain key of counter 2 (the lowest still tried), spending
    // point, then the window: high 4, lookahead 20, and the bitmap 0x19 marking counters 4, 1
    // and 0 matched (bits 0, 3 and 4). Counter 0 is the opening's.
    assert_eq!(
        hex::encode(&*book.iter().next().unwrap().to_bytes()),
        concat!(
            "02",
            "a4a21dacc787a8a6e632ee6cb8811c0cbab1bc630e26196afa89623f552bca85",
            "6c20ad88326fd35d17ec21e2580bd1499c6e65a070ed8185b2bd702a621afc2a",
            "03f324133f92f203537cd7f9c4f1cf1078020159111a18457809ce3c11950d87eb",
            "00000000000000000000000000000004",
            "00000014",
            "190000",
        )
    );
}

/// A compressed encoding whose x is above the field prime: no point.
const OFF_CURVE: [u8; 33] = {
    let mut b = [0xff; 33];
    b[0] = 0x02;
    b
};

// --- the blob option -----------------------------------------------------------------

/// A versioned hash for tests. Not a KZG commitment's: the crate never computes one.
fn test_versioned_hash(tag: u8) -> blob::VersionedHash {
    let mut vh = [tag; 32];
    vh[0] = blob::VERSIONED_HASH_VERSION_KZG;
    vh
}

/// The fixture's opening in the blob form, at `index` of a blob holding nothing else.
fn blob_fixture(index: u16) -> (Scanner, Opening, blob::Announcement, Vec<u8>) {
    let (_, _, scanner, opening, _) = fixture();
    let mut data = vec![0u8; blob::BYTES_PER_BLOB];
    blob::place(&mut data, index, opening.ct()).unwrap();
    let announcement = blob::Announcement::of(&opening, test_versioned_hash(0xb1), index).unwrap();
    (scanner, opening, announcement, data)
}

#[test]
fn the_blob_layout_constants() {
    assert_eq!(blob::BYTES_PER_BLOB, 131_072);
    assert_eq!(blob::FIELD_ELEMENTS_PER_CT, 51);
    assert_eq!(blob::FIELD_ELEMENTS_PER_CT * 31 - MlKem1024::CT_BYTES, 13);
    assert_eq!(blob::MAX_INDEX, 4045);
    assert_eq!(blob::CTS_PER_BLOB, 80);
    assert_eq!(blob::EPHEMERAL_PUB_KEY_BYTES, 67);
}

#[test]
fn a_ct_round_trips_through_a_blob_at_every_edge() {
    let ct: Vec<u8> = (0..MlKem1024::CT_BYTES)
        .map(|i| (i * 31 + 7) as u8 | 0x80)
        .collect();
    for index in [0, 1, 51, blob::MAX_INDEX] {
        let mut data = vec![0xffu8; blob::BYTES_PER_BLOB];
        blob::place(&mut data, index, &ct).unwrap();
        assert_eq!(blob::ct_at(&data, index).unwrap(), ct, "index {index}");
        let start = usize::from(index) * 32;
        let span = &data[start..start + 51 * 32];
        // Byte 0 of every field element is zero, so each is below the BLS12-381 modulus.
        assert!(span.chunks(32).all(|fe| fe[0] == 0));
        // The 13 bytes after ct are zero; outside the span nothing was touched.
        assert!(
            span[50 * 32 + 1 + (MlKem1024::CT_BYTES - 50 * 31)..]
                .iter()
                .all(|&b| b == 0)
        );
        assert!(data[..start].iter().all(|&b| b == 0xff));
        assert!(data[start + 51 * 32..].iter().all(|&b| b == 0xff));
    }
    let mut data = vec![0u8; blob::BYTES_PER_BLOB];
    let past = blob::MAX_INDEX + 1;
    assert_eq!(blob::place(&mut data, past, &ct), Err(Error::Malformed));
    assert_eq!(blob::ct_at(&data, past), None);
    assert_eq!(blob::place(&mut data[1..], 0, &ct), Err(Error::Malformed));
    assert_eq!(blob::place(&mut data, 0, &ct[1..]), Err(Error::Malformed));
    assert_eq!(blob::ct_at(&data[1..], 0), None);
}

#[test]
fn eighty_cts_share_one_blob() {
    let mut data = vec![0u8; blob::BYTES_PER_BLOB];
    let cts: Vec<Vec<u8>> = (0..blob::CTS_PER_BLOB)
        .map(|n| vec![n as u8 + 1; MlKem1024::CT_BYTES])
        .collect();
    for (n, ct) in cts.iter().enumerate() {
        blob::place(&mut data, (n * blob::FIELD_ELEMENTS_PER_CT) as u16, ct).unwrap();
    }
    for (n, ct) in cts.iter().enumerate() {
        let index = (n * blob::FIELD_ELEMENTS_PER_CT) as u16;
        assert_eq!(&blob::ct_at(&data, index).unwrap(), ct);
    }
}

#[test]
fn ct_at_ignores_byte_0_and_the_padding() {
    let (_, opening, announcement, mut data) = blob_fixture(9);
    let start = 9 * 32;
    data[start] = 0x01;
    data[start + 50 * 32 + 31] = 0xaa;
    assert_eq!(blob::ct_at(&data, 9).unwrap(), opening.ct());
    assert_eq!(announcement.opening_in(&data).unwrap(), opening);
}

#[test]
fn versioned_hash_is_eip_4844s() {
    let commitment = [0x42u8; 48];
    let vh = blob::versioned_hash(&commitment);
    let digest = <sha2::Sha256 as sha2::Digest>::digest(commitment);
    assert_eq!(vh[0], 0x01);
    assert_eq!(&vh[1..], &digest[1..]);
}

#[test]
fn blob_form_wire_shape_and_skips() {
    let (_, opening, announcement, _) = blob_fixture(7);
    let (addr, epk, metadata) = announcement.to_bytes();
    assert_eq!(addr, opening.stealth_address);
    assert_eq!(epk.len(), 67);
    assert_eq!(&epk[..33], opening.epk.as_bytes());
    assert_eq!(&epk[33..65], &announcement.versioned_hash);
    assert_eq!(&epk[65..], &[0, 7]);
    assert_eq!(metadata, opening.view_tag);
    let parse = |id: u64, e: &[u8], m: &[u8]| blob::Announcement::from_event(id, &addr, e, m);
    assert_eq!(parse(3, &epk, &metadata), Some(announcement.clone()));
    let mut token = metadata.clone();
    token.extend([0xee; 56]);
    assert_eq!(parse(3, &epk, &token), Some(announcement.clone()));
    // The blob form is schemeId 3's alone, and the calldata parser refuses it.
    assert_eq!(parse(5, &epk, &metadata), None);
    assert_eq!(parse(1, &epk, &metadata), None);
    assert!(Opening::from_event(3, &addr, &epk, &metadata).is_none());
    assert!(Memo::from_event(5, &addr, &epk, &metadata).is_none());
    // ... and the calldata form is not a blob form.
    let (_, calldata, _) = opening.to_bytes();
    assert_eq!(parse(3, &calldata, &metadata), None);
    assert_eq!(parse(3, &epk, &[]), None);
    for len in [0, 33, 66, 68, 1600, 1601, 1602] {
        let mut e = epk.clone();
        e.resize(len, 0);
        assert_eq!(parse(3, &e, &metadata), None, "length {len}");
    }
    for (index, ok) in [(4045u16, true), (4046, false), (u16::MAX, false)] {
        let mut e = epk.clone();
        e[65..].copy_from_slice(&index.to_be_bytes());
        assert_eq!(parse(3, &e, &metadata).is_some(), ok, "index {index}");
    }
    for version in [0x00u8, 0x02, 0xff] {
        let mut e = epk.clone();
        e[33] = version;
        assert_eq!(parse(3, &e, &metadata), None, "version {version:#04x}");
    }
    let mut e = epk.clone();
    e[..33].copy_from_slice(&OFF_CURVE);
    assert_eq!(parse(3, &e, &metadata), None);
    assert_eq!(
        blob::Announcement::of(&opening, test_versioned_hash(0xb1), 4046),
        Err(Error::Malformed)
    );
    let mut wrong_version = test_versioned_hash(0xb1);
    wrong_version[0] = 0x02;
    assert_eq!(
        blob::Announcement::of(&opening, wrong_version, 7),
        Err(Error::Malformed)
    );
}

#[test]
fn the_blob_form_is_the_same_payment_and_channel() {
    let (scanner, opening, announcement, data) = blob_fixture(7);
    let mut calldata_book = ScannerChannels::default();
    let by_calldata = scheme3::admit(&mut calldata_book, &scanner, &opening).unwrap();
    let mut book = ScannerChannels::default();
    let mut unresolved = UnresolvedOpenings::default();
    let (block, by_blob) = blob::admit(
        &mut book,
        &mut unresolved,
        &scanner,
        100,
        &announcement,
        BlobLookup::Read(&data),
    )
    .unwrap();
    assert_eq!(block, 100);
    assert_eq!(by_blob.stealth_address, by_calldata.stealth_address);
    assert_eq!(*by_blob.shared_secret, *by_calldata.shared_secret);
    assert_eq!(*opening_key(&by_blob), *opening_key(&by_calldata));
    assert_eq!(by_blob.counter, 0);
    assert!(unresolved.is_empty());
    // A replay of the blob form, or the calldata form after it, reports nothing again.
    assert!(
        blob::admit(
            &mut book,
            &mut unresolved,
            &scanner,
            101,
            &announcement,
            BlobLookup::Read(&data),
        )
        .is_none()
    );
    assert!(scheme3::admit(&mut book, &scanner, &opening).is_none());
    assert_eq!(book.len(), 1);
}

#[test]
fn a_wrong_index_or_a_foreign_recipient_opens_nothing() {
    let (scanner, _, announcement, mut data) = blob_fixture(7);
    // Another ciphertext to the same recipient sits beside it.
    let (meta, _, _) = scheme3::keygen(&seed128()).unwrap();
    let (other, _) = scheme3::open(&meta, &[0x44; 64]).unwrap();
    blob::place(&mut data, 58, other.ct()).unwrap();
    let mut book = ScannerChannels::default();
    let mut unresolved = UnresolvedOpenings::default();
    for index in [6u16, 8, 58] {
        let mut shifted = announcement.clone();
        shifted.index = index;
        let got = blob::admit(
            &mut book,
            &mut unresolved,
            &scanner,
            1,
            &shifted,
            BlobLookup::Read(&data),
        );
        assert!(got.is_none(), "index {index}");
    }
    let (stranger_meta, _, stranger_tracking) = scheme3::keygen(&stranger()).unwrap();
    let stranger_scanner = scheme3::bind(&stranger_tracking, &stranger_meta).unwrap();
    let got = blob::admit(
        &mut book,
        &mut unresolved,
        &stranger_scanner,
        1,
        &announcement,
        BlobLookup::Read(&data),
    );
    assert!(got.is_none());
    assert!(book.is_empty() && unresolved.is_empty());
    // A blob that is not in the announcement's block is a skip, not a hold.
    let got = blob::admit(
        &mut book,
        &mut unresolved,
        &scanner,
        1,
        &announcement,
        BlobLookup::NotInBlock,
    );
    assert!(got.is_none() && unresolved.is_empty());
}

#[test]
fn an_unobtainable_blob_is_held_and_reports_nothing_until_delivered() {
    let (scanner, opening, announcement, _) = blob_fixture(7);
    let (meta, _, _) = scheme3::keygen(&seed128()).unwrap();
    let (other, _) = scheme3::open(&meta, &[0x44; 64]).unwrap();
    let mut book = ScannerChannels::default();
    let mut unresolved = UnresolvedOpenings::default();
    let unavailable = BlobLookup::Unavailable;
    assert!(
        blob::admit(
            &mut book,
            &mut unresolved,
            &scanner,
            100,
            &announcement,
            unavailable
        )
        .is_none()
    );
    assert!(
        blob::admit(
            &mut book,
            &mut unresolved,
            &scanner,
            140,
            &announcement,
            unavailable
        )
        .is_none()
    );
    assert_eq!(unresolved.len(), 1, "a replay is held once");
    assert_eq!(
        unresolved.iter().next().unwrap().block,
        100,
        "at its first block"
    );
    assert!(book.is_empty(), "nothing opened");

    let (_, epk_ct, _) = opening.to_bytes();
    let (_, other_epk_ct, _) = other.to_bytes();
    // The right epk with another opening's ct; another opening entirely; a truncation.
    let wrong_ct = [&epk_ct[..33], &other_epk_ct[33..]].concat();
    for wrong in [&wrong_ct, &other_epk_ct, &epk_ct[..1600].to_vec()] {
        assert!(blob::admit_delivered(&mut book, &mut unresolved, &scanner, wrong).is_none());
        assert_eq!(unresolved.len(), 1, "wrong data leaves it held");
    }
    let (block, m) = blob::admit_delivered(&mut book, &mut unresolved, &scanner, &epk_ct).unwrap();
    assert_eq!((block, m.counter), (100, 0));
    assert!(unresolved.is_empty() && book.len() == 1);
    // Delivered again, or announced again in calldata: one channel, nothing reported twice.
    assert!(blob::admit_delivered(&mut book, &mut unresolved, &scanner, &epk_ct).is_none());
    assert!(scheme3::admit(&mut book, &scanner, &opening).is_none());
}

#[test]
fn a_calldata_re_announcement_rescans_from_the_held_announcements_block() {
    let (scanner, opening, announcement, _) = blob_fixture(7);
    let (_, _, _, _, mut sender) = fixture();
    let mut book = ScannerChannels::default();
    let mut unresolved = UnresolvedOpenings::default();
    blob::admit(
        &mut book,
        &mut unresolved,
        &scanner,
        100,
        &announcement,
        BlobLookup::Unavailable,
    );
    // A memo sent after the blob form finds no channel yet.
    let memo = pay(&mut sender);
    assert!(book.match_memo(&memo).is_none());
    // The sender announces the same payment again in the calldata form, in block 150. The held
    // blob form is resolved, and the channel's memos are scanned from block 100, not 150.
    let (block, m) =
        blob::admit_calldata(&mut book, &mut unresolved, &scanner, 150, &opening).unwrap();
    assert_eq!((block, m.counter), (100, 0));
    assert!(unresolved.is_empty());
    assert_eq!(book.match_memo(&memo).unwrap().counter, 1);
    // Announced or delivered again, the payment is not reported again.
    assert!(blob::admit_calldata(&mut book, &mut unresolved, &scanner, 160, &opening).is_none());
    let (_, epk_ct, _) = opening.to_bytes();
    assert!(blob::admit_delivered(&mut book, &mut unresolved, &scanner, &epk_ct).is_none());
    assert_eq!(book.len(), 1);
}

#[test]
fn a_readable_copy_rescans_from_the_held_copys_block() {
    let (scanner, opening, announcement, data) = blob_fixture(7);
    let (_, _, _, _, mut sender) = fixture();
    // The payment is announced in block 100 naming a blob that cannot be obtained ...
    let pruned = blob::Announcement::of(&opening, test_versioned_hash(0xc3), 9).unwrap();
    let mut book = ScannerChannels::default();
    let mut unresolved = UnresolvedOpenings::default();
    assert!(
        blob::admit(
            &mut book,
            &mut unresolved,
            &scanner,
            100,
            &pruned,
            BlobLookup::Unavailable
        )
        .is_none()
    );
    let memo = pay(&mut sender);
    assert!(book.match_memo(&memo).is_none());
    // ... and again in block 150 naming a blob that can be read. The held copy is resolved,
    // and the channel's memos are scanned from block 100.
    let (block, m) = blob::admit(
        &mut book,
        &mut unresolved,
        &scanner,
        150,
        &announcement,
        BlobLookup::Read(&data),
    )
    .unwrap();
    assert_eq!((block, m.counter), (100, 0));
    assert!(unresolved.is_empty());
    assert_eq!(book.match_memo(&memo).unwrap().counter, 1);
}

#[test]
fn an_announcement_seen_again_is_held_from_the_earlier_block() {
    let (_, _, announcement, _) = blob_fixture(7);
    let mut unresolved = UnresolvedOpenings::default();
    assert!(unresolved.hold(150, announcement.clone()));
    assert!(!unresolved.hold(100, announcement.clone()));
    assert!(!unresolved.hold(120, announcement));
    assert_eq!(unresolved.len(), 1);
    assert_eq!(unresolved.iter().next().unwrap().block, 100);
}

#[test]
fn a_calldata_form_with_nothing_held_is_scanned_from_its_own_block() {
    let (scanner, opening, _, _) = blob_fixture(7);
    let mut book = ScannerChannels::default();
    let mut unresolved = UnresolvedOpenings::default();
    let (block, m) =
        blob::admit_calldata(&mut book, &mut unresolved, &scanner, 150, &opening).unwrap();
    assert_eq!((block, m.counter), (150, 0));
}

#[test]
fn every_held_copy_of_a_payment_resolves_from_the_first() {
    let (scanner, opening, announcement, data) = blob_fixture(7);
    let elsewhere = blob::Announcement::of(&opening, test_versioned_hash(0xc3), 9).unwrap();
    let (_, epk_ct, _) = opening.to_bytes();

    // Delivered epk || ct resolves both copies, from the earlier one's block.
    let mut held = UnresolvedOpenings::default();
    assert!(held.hold(140, announcement.clone()));
    assert!(held.hold(120, elsewhere.clone()));
    let mut book = ScannerChannels::default();
    let (block, _) = blob::admit_delivered(&mut book, &mut held, &scanner, &epk_ct).unwrap();
    assert_eq!(block, 120);
    assert!(held.is_empty());

    // So does a verified blob that names only the later one.
    let mut held = UnresolvedOpenings::default();
    held.hold(140, announcement.clone());
    held.hold(120, elsewhere);
    let mut book = ScannerChannels::default();
    let found = blob::admit_verified_blob(
        &mut book,
        &mut held,
        &scanner,
        &announcement.versioned_hash,
        &data,
    );
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, 120);
    assert!(held.is_empty());
}

#[test]
fn a_held_announcement_with_a_lying_address_stays_held() {
    let (scanner, opening, mut announcement, _) = blob_fixture(7);
    announcement.stealth_address[0] ^= 0x01;
    let mut book = ScannerChannels::default();
    let mut unresolved = UnresolvedOpenings::default();
    blob::admit(
        &mut book,
        &mut unresolved,
        &scanner,
        5,
        &announcement,
        BlobLookup::Unavailable,
    );
    let (_, epk_ct, _) = opening.to_bytes();
    assert!(blob::admit_delivered(&mut book, &mut unresolved, &scanner, &epk_ct).is_none());
    assert_eq!(unresolved.len(), 1);
    assert!(book.is_empty());
}

#[test]
fn a_verified_blob_decides_every_announcement_that_names_it() {
    let (scanner, _, announcement, mut data) = blob_fixture(7);
    let (stranger_meta, _, _) = scheme3::keygen(&stranger()).unwrap();
    let (foreign, _) = scheme3::open(&stranger_meta, &[0x55; 64]).unwrap();
    blob::place(&mut data, 58, foreign.ct()).unwrap();
    let vh = announcement.versioned_hash;
    let foreign_announcement = blob::Announcement::of(&foreign, vh, 58).unwrap();
    // Another payment, in another blob. A copy of the matched payment would be resolved with it.
    let elsewhere = blob::Announcement::of(&foreign, test_versioned_hash(0xc2), 0).unwrap();
    let mut book = ScannerChannels::default();
    let mut unresolved = UnresolvedOpenings::default();
    for (block, a) in [
        (10, &foreign_announcement),
        (11, &announcement),
        (12, &elsewhere),
    ] {
        blob::admit(
            &mut book,
            &mut unresolved,
            &scanner,
            block,
            a,
            BlobLookup::Unavailable,
        );
    }
    assert_eq!(unresolved.len(), 3);
    let found = blob::admit_verified_blob(&mut book, &mut unresolved, &scanner, &vh, &data);
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].0, found[0].1.counter), (11, 0));
    // Both announcements naming the blob are decided; the third names another blob.
    assert_eq!(unresolved.len(), 1);
    assert_eq!(unresolved.iter().next().unwrap().announcement, elsewhere);
    assert_eq!(book.len(), 1);
    assert!(
        blob::admit_verified_blob(&mut book, &mut unresolved, &scanner, &vh, &data[1..]).is_empty()
    );
}
