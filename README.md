# PQ stealth addresses: pairwise channels and blobs

## TLDR;

In this repository we draft three ERCs on top of [ERC-8441](https://ercs.ethereum.org/ERCS/erc-8441), i.e. `schemeId` 3 of [ERC-5564](https://eips.ethereum.org/EIPS/eip-5564), whose every announcement carries a 1,568-byte ML-KEM ciphertext. Each draft comes with a Rust implementation, test vectors from an independent generator, and gas measured on real transactions.

We TL;DR:
- let a sender and a recipient who already share a 32-byte channel key pay with memos, which announce only the 1-byte view tag and cost less gas than a classical announcement (ERC-WWWW, `schemeId` 5)
- leave open how the channel key is shared, and state what any way of sharing it has to guarantee, e.g. a key agreed in person works
- let every ERC-8441 payment also open a channel, with the key taken from the same hybrid ML-KEM-1024 and secp256k1 exchange (ERC-KKKK, the channel option)
- let an ERC-8441 payment carry its ciphertext in an EIP-4844 blob instead of calldata, and say how a recipient recovers the payment once the blob is pruned (ERC-BBBB, the blob option)
- have a recipient take each option by setting one bit of a 1-byte entry registered under `schemeId` 5, which ERC-KKKK and ERC-BBBB share, so either works without the other

Only the announcement layer is post-quantum: spending stays on ordinary secp256k1 ECDSA. None of the drafts needs a protocol change or a new contract.

## Sizes and gas

| What | Bytes or gas |
|---|---|
| keys, registered once through ERC-6538 | ERC-8441's meta-address under schemeId 3, `spending_pk(33) ‖ viewing_pk_ec(33) ‖ ek(1568)` = 1,634 B; the options under schemeId 5 = 1 B (`0x01` channel, `0x02` blob) |
| opening, once per channel | an ERC-8441 payment, unchanged: `epk ‖ ct` 1,601 B in `ephemeralPubKey`, `view_tag` 1 B in `metadata` = 1,602 B |
| the same payment in the blob form | `epk ‖ versioned_hash ‖ index` 67 B in `ephemeralPubKey`, `view_tag` 1 B = 68 B, with `ct` in a blob |
| memo, each later payment | empty `ephemeralPubKey`, `view_tag` 1 B in `metadata` = 1 B |
| announcement gas, Prague | schemeId 3 opening 88,170, or 29,169 in the blob form plus its blob gas; schemeId 5 memo 26,961 |
| registration gas, first time | schemeId 3 meta-address 1,240,259 (ERC-8441's own), schemeId 5 options 47,181 |
| a whole payment (announce, fund, spend) | schemeId 3 opening 130,170, schemeId 5 memo 68,961 |

A classical announcement of 34 B with no zero byte costs 28,313 gas, so an opening costs 3.11x that, 1.03x in the blob form before its blob gas, and a memo 0.95x. On the other hand, both sides keep a chain key and a counter per channel, and a chain key that leaks gives every later memo on its channel until a new channel replaces it.

The blob-form figure above measures an announcement with a placeholder versioned hash; no blob is sent.

## Channels

A channel runs one way: two parties who pay each other use one channel each way, with independent keys.

ERC-WWWW Section 2 lists what a key source has to guarantee: both parties hold the same key and the recipient's spending key, only they and whoever they delegate to can derive the key, the key is independent of every other secret, the sender knows the recipient scans the channel and still uses that spending key, and the recipient can recover the key. A key agreed in person meets this, and so does ERC-KKKK's channel option.

Under the channel option the opening is an ERC-8441 payment, byte for byte, and nothing onchain marks it as an opening. Both sides derive the channel key from the payment's own hybrid exchange under a separate domain separator, which costs a scanner one hash per matched payment and a sender one hash per payment.

A sender sends its first memo only once the opening is in a finalized block, and keeps every memo within 20 counters of its last finalized memo and of any memo still pending, so the scanner's window always finds it. When a recipient registers its keys again, e.g. after a key leaked or to end a delegation, each sender stops using its channel and its next payment opens a new one. This holds even if the keys are the same, so changing keys and changing them back doesn't revive a channel the recipient may have stopped scanning.

Both sides walk a hash chain from the channel key, one step per memo, and keep only the chain key of the lowest counter they still need. So a stolen device, a backup or a delegated scanner holding a channel's state finds the memos from its counter on and none before. A recipient can hand one channel to a scanning service from a chosen counter as `(channel_id, j, c_j, spending_pk)`, without the tracking key, and the service sees that channel from `j` on and nothing else. The handover carries no window, so it comes with a block to scan from, e.g. the opening's. The tracking key still gives every channel key from its opening, so a device that holds it gets no forward secrecy from the chain, and recovery from the tracking key still finds every memo.

## Blobs

Under ERC-BBBB the blob form is the same ERC-8441 payment, under the same keys and domain separators, and it opens the same channel if the recipient also takes ERC-KKKK's option. Only the announcement's `ephemeralPubKey` changes, to name the ciphertext in a blob of the same block.

A blob is pruned after about 18 days. A scanner that cannot obtain a blob holds the announcement and reports nothing for it, until anyone delivers the ciphertext and it authenticates against the announced address. The cheapest recovery is the sender sending `epk ‖ ct` again out of band. Announcing the calldata form of the same payment again also works, but links the two announcements onchain. Either way, and also when the scanner later reads another blob-form copy of the payment, it scans the channel's memos from the block of the first copy, not of the later one.

## Status

| Draft | What it specifies | Vectors |
|---|---|---|
| ERC-WWWW, `spec/ERC-WWWW-schemeid5.md` | `schemeId` 5: what a key source must guarantee, the payment secret, the sender's counter, the scanner's window, channel state, the memo and its match test | `section-1.json`, `section-2.json`, `section-3.json` |
| ERC-KKKK, `spec/ERC-KKKK-erc8441-channels.md` | the 1-byte options entry and its channel bit; the channel key from an ERC-8441 payment, the opening and its match | `section-4.json` |
| ERC-BBBB, `spec/ERC-BBBB-erc8441-blobs.md` | the same entry's blob bit; the ciphertext's layout in a blob, the 67-byte blob form, the scanner, and recovery once the blob is pruned | `section-5.json` |

All three are drafts: none has an ERC number or a `discussions-to` thread yet, and `schemeId` 5 is not reserved with the ERC-5564 authors. ERC-KKKK and ERC-BBBB apply to ERC-8441 with ML-KEM-1024.

## What is here

| Path | What it is |
|---|---|
| `spec/ERC-*.md` | the three drafts, in the ERCs repository format; their links resolve once each is at `ERCS/erc-NNNN.md` with its vector files under `assets/eip-NNNN/vectors/` |
| `crates/core` | errors, the delegation check, the deterministic seed streams used by the vectors and the harness, and schemeId 3's `StealthScheme` trait |
| `crates/ec` | secp256k1: SEC1 decoding, ECDH, scalar and point addition, the address |
| `crates/kem` | ML-KEM-1024, over `ml-kem`, checked against NIST's ACVP cases |
| `crates/channel` | `pairwise` and `sap` (ERC-WWWW): the hash chain, the payment secret, the sender's counter, the scanner's window, role tags, memos, the sender's and scanner's channels, handover, persistence and the spend key, from any 32-byte key; `scheme3` (ERC-KKKK Sections 2 to 6): the options entry, ERC-8441's keys, combiner, payment and match, and the channel key; `blob` (ERC-BBBB Sections 2 to 7): the layout, the blob form, and held announcements and their recovery |
| `vectors/` | the fixtures, each row saying what it pins and which wrong output it catches |
| `harness/` | gas and receiver scanning benchmarks, with measured snapshots and checks against the pinned contracts |
| `tools/` | fixture generation, size derivation, and offline checks of the receipts and documents |
| `contracts/` | a readable source for the ERC-5564 announcer; the harness pins the deployed runtime bytes |

`crates/core`, `crates/ec`, `crates/kem`, `tools/vecprim.py`, the ACVP file, the pinned contract bytecode and three harness modules are shared with the schemeId 3 repository, so their comments cite ERC-8441's sections. `tools/shared_with_scheme3.json` lists them with a sha256 each, and `tools/check_shared.py` checks them against it. `pqsa-channel` does not implement `StealthScheme`, which is stateless, since a channel keeps state. `scheme3` implements only the parts of ERC-8441 an opening needs, and `blob` serves a recipient that takes both options.

## Tests

```bash
cargo test --workspace
python3 tools/run_selftests.py
python3 tools/gen_vectors.py --check
```

- `cargo test` runs the unit tests and `crates/channel/src/spec_vectors.rs`, which runs all 31 vector rows through the implementation
- `run_selftests.py` runs the `tools/test-*.py` scripts, `check_measured.py` and `check_shared.py`
- `gen_vectors.py --check` regenerates `vectors/` and compares it with what is committed
- `python3 tools/check_shared.py --against ../pq-stealth-scheme3-public` compares the shared files with a schemeId 3 checkout

The vectors come from `tools/vecprim.py` and `tools/gen_vectors.py`, which share no code with the Rust implementation: the payment secrets, the scanner's window, the options entry, the channel option, the replay rules, and the blob layout and recovery are written once in Python from the specification and once in Rust. The ML-KEM values are NIST's ACVP cases, vendored at `vectors/tier1/`.

Gas, against a local Anvil node (see `harness/README.md`):

```bash
python3 harness/bench.py all --check
```

The [channel reuse benchmarks](harness/channel-reuse/README.md) add two checks beyond those gas figures:
real blob publication with commitment and proof checks and recovery of the announced ciphertext,
and receiver CPU and heap measurements for per-channel tag lookup and a global address index.
The scanner results include index construction costs, which can outweigh the saving during a short scan.

## Compatibility with schemeId 3

- an opening is an ERC-8441 payment, byte for byte, announced under schemeId 3. An ERC-8441 sender that knows nothing of schemeId 5 opens channels it never uses, and an ERC-8441 scanner finds the opening's payment as usual. V5-13 pins the opening against ERC-8441's payment secret, view tag and address
- the recipient's keys are its ERC-8441 keys, registered under schemeId 3. The schemeId 5 slot holds only the options, and a sender sends memos only if the channel bit is set, and uses the blob form only if the blob bit is (Section 2 of ERC-KKKK and ERC-BBBB, V5-09)
- once secp256k1 signatures can be forged, a sender uses an option only if every value of the entry since then sets it, as the registry's events show, so a forged entry can only turn options off (Section 2, item 7 of either)
- `ss_3`, ERC-8441's payment secret, and `k_pairwise` are the same combiner over the same six inputs under different domain separators (`pq-stealth/hybrid-payment/v1` and `pq-stealth/pairwise/v1`), so neither gives the other, and disclosing one payment's `ss_3` does not disclose its channel
- `section-1.json` has the same values as ERC-8441's vectors
- `crates/core`, `crates/ec` and `crates/kem` are meant to be byte-identical to the schemeId 3 repository's, so a wallet that uses both schemes can build one copy of them, e.g. with a Cargo `[patch]` section pointing both at the same source. Right now the KEM crate, `crates/core/src/lib.rs` and `tools/vecprim.py` differ from the schemeId 3 repository's, which has its own ML-KEM-1024 code and KEM test files. Until they match, a wallet builds each repository's copy. `check_shared.py --against` lists the differences

## Implementation notes

Secrets:
- owned seeds, shared secrets, channel keys, chain keys and offsets use `zeroize::Zeroizing`, and spending keys use `secrecy::SecretBox<[u8; 32]>`. Signer input is borrowed with `pqsa_channel::sap::spend_key_bytes(&key)`
- persisted channel records (`sap::SenderChannel::to_bytes`, `sap::ScannerChannel::to_bytes`) are secret and returned as `Zeroizing<Vec<u8>>`, and a unit test pins their bytes. The aggregate secret types redact their `Debug` output

Chain: a channel holds its id and one `pairwise::Chain`, which only moves forward and overwrites each key it leaves, and never `k_pairwise`. A sender's record is 114 B, `0x01 ‖ channel_id ‖ c_next ‖ spending_pk ‖ next`, and a scanner's holds the chain key of its window's lowest counter. A unit test checks that neither record holds `k_pairwise` or any chain key or payment secret below its counter. `ScannerChannel::hand_over(j)` and `ScannerChannels::take_over` move a channel to another scanner from counter `j`.

Counters: `SenderChannel::pay` takes the highest counter whose memo is finalized and the lowest one still pending, and returns `None` rather than a memo the scanner's window could miss. A memo carries neither its channel nor its counter, and the sender's chain key no longer derives earlier memos, so the wallet keeps each memo's counter and address until the memo is finalized, and reads both values from those and the log. `SenderChannel` is not `Clone`, since two copies of one counter would use each counter twice.

Idle channels: `ScannerChannels::retire` stops deriving a channel's window but keeps the channel, so a replayed opening doesn't open it again. `resume` derives the window again, after which the wallet scans the memos published since the channel was retired. `retired()` lists retired channels for persistence, and `restore_retired` loads them back, before any scan.

Roles: `SenderChannel` and `ScannerChannel` are separate types with no conversion between them, and each persisted record starts with a role byte that the other type refuses. Hence a wallet that both sends and receives cannot report its own memos as incoming payments.

Randomness and key seeds:
- `scheme3::open_random` is the sender: it draws `esk` and ML-KEM's `m` from the operating system's CSPRNG, as ERC-8441 and ERC-KKKK Section 5 require
- the seeded `scheme3::open` takes that randomness as input, so that the vectors and the gas harness are reproducible, and is not a sender for real payments. The harness feeds it seeds from SHAKE256 over a fixed secret and a counter
- `keygen_seed` in `crates/core` derives a keygen seed from a 32-byte master key with HKDF-SHA256. It is one way to meet ERC-8441's key-generation rules, not part of these standards. The harness uses it under this repository's own label, so its keys are not the schemeId 3 fixture's

Retention: a sender that keeps a channel should also keep the opening's `epk ‖ ct` (1,601 B), so it can deliver the opening again to a recipient who missed it (ERC-KKKK Section 5, ERC-BBBB Section 7). For a payment in the blob form this is the cheapest recovery once the blob is pruned, and the recipient should keep each matched payment's `ct`, since its seed cannot recover it after that (ERC-BBBB Sections 6 and 7). `ss_3` gives the payment but not its channel key, so it is enough only for a payment that opened no channel.

## License

Apache-2.0 for the code (`LICENSE`), CC0 for the specification text (`LICENSE-CC0`) per EIP-1.
