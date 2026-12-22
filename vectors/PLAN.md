# Conformance vector plan: schemeId 5 memos, and ERC-8441's channel and blob options

## 1. Each test vector is explainable

Each file is `{"section": ..., "vectors": {id: row}}`, and in it each row states the claim, its inputs, the expected output and the wrong outputs it distinguishes, e.g. V1-03:

```json
"V1-03": {
  "claim":  "the range check MUST reject base = 0",
  "given":  { "base": "0000…0000" },
  "expect": { "outcome": "fail" },
  "wrong":  { "offset": "0000…0000",
              "note": "no range check: offset 0 makes the stealth address the address of
                       spending_pk itself, which links the payment to the registered key" }
}
```

`wrong` is left out where no likely mistake needs naming (V1-01). A row whose constant is still a proposal also carries `"provisional": true` and a `provisional_because`.

### Two tiers of test vectors

| Tier | Covers | Oracle | Who generates it |
|---|---|---|---|
| 1 | ML-KEM-1024 itself | FIPS 203 / NIST ACVP | nobody: vendored at a pinned commit |
| 2 | everything below | the specification text | a standalone generator, no project code |

### One recipient, three KEM keys

NIST's ACVP keygen, encapsulation and decapsulation cases use different keys, and the generator runs no KEM, so the rows use three keys:
- V5-10's recipient holds the `(d, z)` of an ACVP keygen case, so its schemeId 3 meta-address carries NIST's `ek`. It is not ERC-8441's V3-09 recipient
- V5-12's channel key comes from an ACVP encapsulation case (`ek`, `m`, `ct`, `ss_pq`) and a fixed `esk`. The memo rows V5-01 to V5-08 start from that key and V5-10's `spending_pk`, so they pin schemeId 5 without any KEM. ERC-WWWW does not specify where a key comes from, and any 32 bytes would do, but taking V5-12's lets every row share one
- V5-14, V5-15 and V5-16 take an ACVP decapsulation case, whose `dk` exists only in expanded form, as the recipient's KEM key, and give `ss_pq` for an implementation that holds keys as `(d, z)` seeds. The blob rows VB-01 to VB-05 carry V5-14's opening in the blob form, and VB-04 repeats its recipient's keys, so they need no further KEM case

---

## 2. Section1: common definitions

| Id | Claim | Given | Expect | Wrong |
|---|---|---|---|---|
| V1-01 | `H(ss) = SHA256(DS_offset ‖ ss)`, range-checked | a fixed `ss` | `base`, and `offset = base` | — |
| V1-02 | every digest is big-endian | an `ss` whose digest starts `0x01` and ends `0x80` | the integer, MSB first | a little-endian read gives a different scalar and a different address, so the payment goes to an address the recipient cannot spend from, with no error |
| V1-03 | the range check MUST reject `base = 0` | `base = 0x00…00` | failure | `offset = 0`: no range check, and the stealth address is then the address of `spending_pk` itself |
| V1-04 | the range check MUST reject `base = n` | `base = n_secp256k1` | failure | reduced mod n to 0, which some libraries do silently |
| V1-05 | `base = n − 1` is valid | `base = n − 1` | `offset = n − 1` | rejected: an off-by-one in the bound loses a legitimate payment |
| V1-07 | `view_tag = SHA256(DS_viewtag ‖ ss)[0]` | a fixed `ss` | one byte | an eight-byte tag, `[0..8]`, which matches nothing a conforming sender emits; taking `[31]` instead of `[0]`; or the leading byte of `H(ss)` instead of a separate digest |

Section1 is ERC-8441's, row for row: every value and identifier in `section-1.json` is the same, so there is no V1-06, and only V1-07's note differs, because it cites this document's sections.

## 3. Section2: schemeId 5 memos (ERC-WWWW)

ERC-WWWW Sections 1, 4, 5, 7 and 8: memos, their stealth keys and wire shape, and the address as the deciding test. ERC-8441's own rows (its key generation, meta-address decoding, encapsulation key check and announcement parsing) are ERC-8441's vectors and are not repeated.

| Id | Claim | Given | Expect | Wrong |
|---|---|---|---|---|
| V5-02 | a memo is `stealthAddress`, an empty `ephemeralPubKey` and the view tag, and memos start at counter 1 | V5-12's key and V5-10's `spending_pk`, counters 1 to 3 | three memos of 1-byte payload | a memo at counter 0, which no scanner tries; or the counter on the wire |
| V5-03 | the stealth key pair of a memo | V5-10's spending key and `ss_1`; then `spending_sk = n − 1` | `H(ss_1)`, `stealth_pk`, `stealth_sk`, the address; the sum past `n` reduced mod `n` | a multiplicative tweak; hashing `k_pairwise` instead of `ss_1`, which gives one address for the whole channel; reducing mod 2^256 |
| V5-04 | `address = keccak256(uncompressed(pk)[1..])[12..32]` | V5-03's `stealth_pk`, both encodings | the 20-byte address and its EIP-55 form | keccak of the compressed form; with the `0x04` prefix; `[0..20]` |
| V5-05 | under schemeId 5 a memo is the only shape: an empty `ephemeralPubKey` and a non-empty `metadata`, and any other shape is a skip at the entry point | `ephemeralPubKey` of 0, 1, 33, 1,601 B; `metadata` of 0, 1, 57 B | memo for 0 B with non-empty `metadata`; skip otherwise | raising on a stranger's bytes; or reading a 1,601-byte field under schemeId 5 as an opening, which only its base scheme's `schemeId` carries |
| V5-06 | the view tag is `metadata[0]`, and later bytes are ignored | a memo's `metadata` = the tag alone, then the tag and ERC-5564's 56-byte native-token block | both parse, to the same tag | requiring `metadata` to be exactly one byte, which skips every sender following ERC-5564's token-metadata recommendation |
| V5-08 | the announced `stealthAddress` decides a memo | V5-12's channel at `h = 0`; the memo at counter 1, then with another address | match; skip, and `h` stays 0 | matching memos on the one-byte tag, which foreign memos carry 1 time in 256 per counter tried |

## 4. Section3: the counter secret and the window (ERC-WWWW)

ERC-WWWW Sections 3, 5 and 6: the hash chain and the payment secret at each counter, the scanner's window, and a channel handed over.

| Id | Claim | Given | Expect | Wrong |
|---|---|---|---|---|
| V5-01 | `c_0 = k_pairwise`, `c_i = SHA256("pq-stealth/pairwise-chain/v1" ‖ c_(i−1) ‖ u128be(i))` and `ss_i = SHA256("pq-stealth/pairwise-payment/v1" ‖ c_i ‖ u128be(i))` | V5-12's key, counters 1, 2 and 3; a chain key held at counter 2^64 | three chain keys, payment secrets and view tags; `ss` at 2^64 and the next chain key | `ss_i` from `k_pairwise`, which keeps every earlier payment in the channel's state; `c_i` used as `ss_i`; an 8-byte counter, a little-endian one, or the separators appended: each a different secret, and the counter is never published to correct it |
| V5-07 | the window: a memo is tried at every unmatched counter `c ≥ 1` with `h − SCAN_LOOKAHEAD < c ≤ h + SCAN_LOOKAHEAD` | V5-12's channel just opened, `h = 0`, `SCAN_LOOKAHEAD = 20`, memos sent at counters 21, 20, 1, 1, 21, 41, 2, 22 | skip, match 20, match 1, skip, match 21, match 41, skip, match 22 | trying only counters above `h`, which loses out-of-order memos; an unbounded window below `h`; or matching a replayed memo twice |
| V5-07a | a channel handed over at counter `j` as `(j, c_j, spending_pk)` starts at `h = j − 1` with every counter below `j` matched | V5-12's channel handed over at 5: `c_5`, `SCAN_LOOKAHEAD = 20`, memos sent at counters 4, 5, 3, 7, 6, 1 | skip, match 5, skip, match 7, match 6, skip | opening it as a new channel with `c_5` read as `c_1`, which finds none of its memos; or handing over `k_pairwise`, which gives counters 1 to 4 as well |

## 5. Section4: the options entry and the channel option (ERC-KKKK)

ERC-KKKK Sections 2 to 6: the options entry, the recipient's keys, the channel key and the inputs it binds, the opening as an unchanged ERC-8441 payment, matching an opening, and replayed and re-delivered openings.

| Id | Claim | Given | Expect | Wrong |
|---|---|---|---|---|
| V5-09 | the schemeId 5 registry entry is one byte of options: bit 0 (`01`) opens a channel from every schemeId 3 payment, bit 1 (`02`) reads schemeId 3 payments in the blob form, other bits are ignored, and an entry of any other length opts into nothing | entries `01`, `02`, `03`, `83`, `fc`, `00`, empty, `0300` and `0003` | which options each opts into, and the entry a registrant would write for it: `01`, `02`, `03`, `03`, then none | ignoring an entry with a reserved bit set, which a later option would turn off for older senders; reading the first byte of a longer entry; or sending memos or the blob form to a recipient whose entry does not set the bit |
| V5-10 | the channel option's recipient keys are ERC-8441's, deterministic in the seed | a 128-byte seed whose `kem_seed` is ACVP keygen `(d, z)` | the 1,634-byte schemeId 3 meta-address, the 96-byte tracking key, the 32-byte master | calling the KEM's randomness-taking keygen and ignoring `kem_seed`: undetectable until the owner restores from seed and can open no channel |
| V5-11 | the channel-key domain separator `"pq-stealth/pairwise/v1"` is the first input, neither appended nor length-prefixed | the IKM | `k_pairwise` | appending it, or length-prefixing it |
| V5-12 | IKM is exactly `ss_ec ‖ ss_pq ‖ epk ‖ ct ‖ viewing_pk_ec ‖ ek`, in that order, with `ss_ec` the x-coordinate alone | the six parts, from `esk` and ACVP encapsulation tcId 51 | `k_pairwise` | any other order, and any omission; the three-field form; the KEM-only key `SHA3-256("pq-stealth/pairwise-pq/v1" ‖ ss_pq)`; `ss_ec` as a 33-byte compressed point |
| V5-12a | `ct` is bound in | two openings with the same `epk` and `ss_ec` but different `ct` | different keys | the same key, which loses the combiner's IND-CCA argument |
| V5-12b | `viewing_pk_ec` is bound in | one `ss_ec` against two registered viewing keys | different keys | the same key |
| V5-12c | `epk` is bound in | the parity byte flipped `0x02`↔`0x03` | a different key | the same key: the flipped point has the same x-coordinate |
| V5-13 | the opening is ERC-8441's schemeId 3 announcement, unchanged, and the channel key is not its payment secret | V5-12's parts | ERC-8441's `ss_3`, its view tag and address, the announcement `announce(3, …)`; `k_pairwise` different from `ss_3` | reusing `"pq-stealth/hybrid-payment/v1"`, which makes the channel key the base payment's secret; or deriving the channel key from `ss_3` alone, which hands the channel to anyone given one payment's secret |
| V5-14 | the announced `stealthAddress` decides an opening: a matched schemeId 3 payment opens its channel at `h = 0`, and a view-tag match with another address opens nothing | ACVP decapsulation tcId 96, `valid decapsulation`, as the recipient's KEM key; the honest address, then the one a sender that hashed the `0x04` prefix announces | match at counter 0 and the channel opened, its first memo at counter 1; skip, nothing opened | deciding on the one-byte tag, which lets 1 in 256 foreign payments open a channel |
| V5-15 | a view-tag mismatch is a skip that opens nothing, and decapsulation does not fail | ACVP decapsulation tcId 97, `modified ciphertext`, as the recipient's KEM key; an opening with the derived address and a wrong tag | 32 bytes and no error; skip, nothing opened; match and open after correcting only the tag | opening a channel because decapsulation succeeded, which keeps a channel for every schemeId 3 payment anyone publishes |
| V5-16 | a replayed opening opens one channel and reports no second payment, and re-delivers the channel to a scanner that missed it | V5-14's opening and its memo at counter 1, in two orders: opening, memo, opening; then memo, opening, memo | match 0, match 1, skip; one channel, `h = 1`. Then skip, match 0, match 1 | opening the channel again, which rewinds `h` or reports counter 0 twice; or refusing a replay outright, which leaves a scanner that missed the opening without its channel |

## 6. Section5: the blob option (ERC-BBBB)

ERC-BBBB Sections 3 to 7: the layout of a ciphertext in a blob, the 67-byte blob form, which form an announcement is, the scanner with and without the blob, and recovery. Every row uses V5-14's opening and recipient, and VB-04 gives the recipient's keys in full, so the file does not need ERC-KKKK's. The versioned hash is a placeholder (Section 4).

| Id | Claim | Given | Expect | Wrong |
|---|---|---|---|---|
| VB-01 | a ciphertext takes 51 field elements from its index, 31 bytes into bytes 1 to 31 of each, byte 0 zero and the 13 bytes after it zero | V5-14's `ct`, index 7 | the 51 field elements, each below the BLS12-381 modulus; the blob zero elsewhere | 32 bytes per field element, or the zero byte last: either puts a field element at or above the modulus, which no blob may carry |
| VB-02 | the blob form is `announce(3, address(ss_3), epk ‖ versioned_hash ‖ u16be(index), view_tag(ss_3))`, the calldata form's payment with `ct` moved | V5-14's opening, a placeholder versioned hash, index 7 | the 67-byte `ephemeralPubKey`; V5-14's `ss_3`, address, view tag and `k_pairwise` | the index little-endian, which reads zeros; a blob-only domain separator, which pays an address no ERC-8441 scanner derives |
| VB-03 | an announcement is the calldata form at 1601 bytes, the blob form at 67 with version `0x01` and an index of at most 4045, and otherwise a skip; the blob form is schemeId 3's alone | 18 announcements: each length near both forms, indices 4045, 4046 and 65535, versions `00` and `02`, an off-curve `epk`, no metadata, schemeIds 5 and 1 | the form of each, and its index | reading a 67-byte field under schemeId 5; accepting an index whose ciphertext runs off the blob |
| VB-04 | a scanner reads `ct` at the announcement's index and matches the payment as ERC-8441 does; no blob of that hash in the block is a skip; an unobtainable blob is held and reports nothing | VB-02's blob form, VB-01's blob, V5-14's recipient in full | V5-14's `ct`, the match at counter 0 and its channel, the first memo at counter 1; skip; held | an index off by one, which reads `ct[31..]` and zeros; treating an unobtainable blob as a skip, which loses the payment |
| VB-05 | a held announcement reports nothing until delivered data authenticates: `epk ‖ ct` from anyone, the calldata form announced again, or a blob checked against its hash; data that does not authenticate leaves it held, and the channel opens once | four sequences: late delivery with a rescan, the calldata form announced again with a memo before it, wrong data, an archived blob | each step's outcome, the block each rescan starts from, and how many stay held | reporting before anything authenticates; dropping a held announcement on wrong data; reporting the payment twice; rescanning from the calldata form's block |

## 7. Deliverables, in order

1. `tools/gen_vectors.py`: standalone, Python standard library only, with its arithmetic in `tools/vecprim.py`. It imports nothing from the implementation in `crates/`, and emits one JSON file per section plus a manifest with a sha256 per file
2. `vectors/*.json`: the sets above, committed
3. `crates/channel/src/spec_vectors.rs`: runs every row through the reference implementation

## 8. What no fixture can check

| What | Why a fixture cannot reach it |
|---|---|
| role separation (ERC-WWWW Section 6) | a requirement on the shape of state, not an input/output pair. The reference has separate sender and scanner types and role-tagged persistence, unit-tested |
| erasing chain keys (ERC-WWWW Sections 4 to 6) | an assertion about what state no longer holds. The reference keeps one chain key per channel and role, and a unit test checks that neither record holds `k_pairwise` or any chain key or payment secret below its counter |
| a counter whose offset fails | no findable counter makes `H(ss_i)` fail, so the sender's skip (ERC-WWWW Section 4) has no input to pin |
| sender randomness and counter non-reuse | properties of a sequence of calls |
| the master-recovery hazard | an assertion about what an implementation must not disclose |
| recovery with a wider window | a choice of the recovering scanner; the reference tests it as a unit |
| a sender using an option only if every value of the entry since forgery became possible sets it (ERC-KKKK and ERC-BBBB Section 2, item 7) | it depends on when the sender considers forgery possible, which is a policy and not an input |
| a blob's KZG commitment and versioned hash (ERC-BBBB Section 4) | the commitment needs EIP-4844's trusted setup, which neither the generator nor the reference carries; a consensus client checks a blob against its versioned hash, and the rows use a placeholder hash |
| a wrong ciphertext delivered for a held announcement (ERC-BBBB Section 7) | V5-14's KEM key is NIST's expanded `dk`, with one ciphertext and its `ss_pq`, so another ciphertext's implicit-rejection value under it is not NIST's; the reference tests the case with keys it generates, unit-tested |
