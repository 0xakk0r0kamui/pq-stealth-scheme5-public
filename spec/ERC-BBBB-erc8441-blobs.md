---
eip: BBBB
title: Blob delivery for ERC-8441 ciphertexts
description: An ERC-8441 payment can carry its ML-KEM ciphertext in an EIP-4844 blob, with recovery once the blob is pruned
author: namnc (@namnc)
discussions-to: <ethereum-magicians thread, to be opened>
status: Draft
type: Standards Track
category: ERC
created: 2026-12-17
requires: 4844, 5564, 6538, 8441
---

## Abstract

This ERC specifies an option a recipient of [ERC-8441](./eip-8441.md) `schemeId` 3 payments can take,
by setting one bit of a one-byte entry it registers with [ERC-6538](./eip-6538.md).
With the option, a `schemeId` 3 announcement can carry its 1568-byte ciphertext in an [EIP-4844](./eip-4844.md) blob,
and announce 67 bytes in its place.
The payment, its address and its view tag are unchanged.
A blob is pruned after about 18 days,
so this ERC also specifies what a scanner does with an announcement whose blob it cannot obtain:
it holds the announcement, reports nothing for it,
and resolves it once anyone delivers a ciphertext that authenticates against it.

ERC-8441 itself is unchanged.
A sender or scanner that implements ERC-8441 alone interoperates with one that implements this ERC,
and a sender uses the blob form only with a recipient that has taken the option.
[ERC-KKKK](./eip-KKKK.md) defines another bit of the same entry, for pairwise channels opened by ERC-8441 payments.
Each of the two ERCs can be implemented without the other.

## Motivation

The ciphertext is almost all of an ERC-8441 announcement:
1568 of its 1602 bytes, which puts its gas on the [EIP-7623](./eip-7623.md) calldata floor at about three times a classical announcement's (Cost).

Blob space is priced apart from calldata and is meant for data that has to be available for a while, not forever.
A ciphertext a recipient decapsulates once is such data,
as long as a recipient who misses the window can still recover its payment.
ERC-KKKK removes the ciphertext from later payments to the same recipient.
The first payment, and every payment to a recipient who is paid once, still carries one,
and this ERC moves it to a blob.

The blob form changes what a recipient's scanner has to do,
so a sender needs to know the recipient has taken the option before it relies on it.
One registered byte tells the sender, without changing ERC-8441's own registration.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

### 1. Notation

- `a || b` is byte concatenation, and `x[i..j]` is bytes `i` (inclusive) to `j` (exclusive) of `x`.
- `0^n` is `n` zero bytes, and `u16be(i)` is the 2-byte big-endian encoding of `i`.
- `SHA256` is SHA-256 as specified in Federal Information Processing Standard (FIPS) 180-4.
- `epk` is the sender's 33-byte compressed secp256k1 ephemeral public key, and `ct` the 1568-byte ML-KEM-1024 ciphertext, of an ERC-8441 payment.
  `ss_3` is the payment's secret, and `address(ss_3)` and `view_tag(ss_3)` are the stealth address and the view tag ERC-8441 derives from it.
- A blob, a field element, `BLS_MODULUS`, `FIELD_ELEMENTS_PER_BLOB` (4096) and the versioned hash are EIP-4844's.
  A blob is 4096 field elements of 32 bytes each, `blob[32j..32j+32]` being field element `j`,
  each read as a big-endian integer that MUST be below `BLS_MODULUS`.
  A versioned hash is `0x01 || SHA256(commitment)[1..32]`, for the blob's KZG commitment.
- The **calldata form** is ERC-8441's announcement, `announce(3, address(ss_3), epk || ct, view_tag(ss_3))`,
  with a 1601-byte `ephemeralPubKey`.

This ERC applies to ERC-8441 at parameter set ML-KEM-1024.
ERC-8441 is normative for the payment, its match and its spend, which this ERC does not change.

### 2. The options entry

A recipient registered under `schemeId` 3 takes options by registering with ERC-6538:

```
registerKeys(5, entry)
entry = options                                                                      1 B

bit 0, 0x01   CHANNEL   opens a channel from every schemeId 3 payment it matches,
                        and scans the channel for ERC-WWWW memos                   (ERC-KKKK)
bit 1, 0x02   BLOB      reads schemeId 3 payments in the blob form (this ERC, Sections 3 to 7)
```

ERC-KKKK defines CHANNEL, and states items 1 to 4 and 7 in the same words.

1. A registrant MUST set at least one of bits 0 and 1 of a one-byte entry, and every other bit to zero.
   It takes no option by registering the empty entry.
2. A reader reads a one-byte entry bit by bit, and MUST ignore every bit other than 0 and 1.
3. An entry of any other length, the empty entry included, takes no option.
   A reader MUST NOT read part of a longer entry.
4. A recipient MUST set a bit only if its scanner meets the specification the bit names.
5. A sender MUST NOT pay a recipient in the blob form unless the recipient's entry sets BLOB.
   A sender that does not find BLOB pays in the calldata form.
6. A recipient who clears BLOB, or the entry, SHOULD keep reading the blob form
   for payments sent before the sender read the new entry,
   and SHOULD keep its held announcements (Section 7).
7. An ERC-6538 entry is usually authorized by a secp256k1 key, as the registering account or through a signature,
   and a quantum computer can forge either.
   Once a sender considers such forgery possible, it MUST NOT use an option
   unless every value the entry has held since before that point sets it,
   as the registry's `StealthMetaAddressSet` events for the entry show,
   or the sender can authenticate the changes by other means.
   A forged entry can then only turn options off (Security Considerations).

The entry carries no key: the keys are the recipient's ERC-8441 keys, registered under `schemeId` 3.
`schemeId` 5 has no entry of its own ([ERC-WWWW](./eip-WWWW.md) Section 8), so ERC-KKKK and this ERC use its slot.

### 3. Blob layout

In the blob form a ciphertext occupies 51 consecutive field elements of a blob, starting at field element `index`.
Each field element carries 31 bytes of it in its bytes 1 to 31,
and its byte 0 is zero, so that every field element is below `BLS_MODULUS`:

```
for j in 0 .. 51:
    blob[32(index+j)]                         = 0x00
    blob[32(index+j)+1 .. 32(index+j)+32]     = (ct || 0^13)[31j .. 31j+31]
```

51 field elements carry 1581 bytes, and the 13 after `ct` are zero.

1. `index` MUST be at most 4045, so that the ciphertext ends inside the blob.
2. The sender MUST write `0x00` in byte 0 of each of the 51 field elements, and `0^13` after `ct`.
3. A scanner reads

   ```
   ct = (blob[32(index+j)+1 .. 32(index+j)+32] for j in 0 .. 51, concatenated)[0 .. 1568]
   ```

   and MUST ignore byte 0 of each field element and the 13 bytes after `ct`.
4. The blob's other field elements are not this ERC's.
   A blob MAY carry several ciphertexts, up to 80, each named by its own announcement, and MAY carry other data.

### 4. The blob form

```
announce(3, address(ss_3), epk || versioned_hash || u16be(index), view_tag(ss_3))
ephemeralPubKey = epk(33) || versioned_hash(32) || index(2)                        67 B
```

1. `stealthAddress`, `epk` and `metadata` are the calldata form's,
   including [ERC-5564](./eip-5564.md)'s optional token metadata after the view tag.
2. `versioned_hash` is the versioned hash of the blob that carries `ct`.
   Its first byte MUST be `0x01`.
3. `index` is the field element at which `ct` starts (Section 3).

Under `schemeId` 3, a 1601-byte `ephemeralPubKey` is the calldata form and a 67-byte one is the blob form.
The blob form is defined under `schemeId` 3 only.
Every input to ERC-8441's combiner is the calldata form's,
so the payment secret `ss_3`, the stealth address and the view tag are too,
and so is every value another option derives from them, e.g., ERC-KKKK's channel key.

### 5. Sender

1. The sender MUST make the payment as ERC-8441 specifies,
   and MUST NOT change any input to ERC-8441's combiner for the blob form.
2. It places `ct` in a blob as Section 3 specifies, and computes the blob's versioned hash as EIP-4844 specifies.
3. The blob MUST be carried by a transaction included in the same block as the announcement.
   The announcing transaction SHOULD carry it.
4. It MUST NOT use the blob form unless the recipient's entry sets BLOB (Section 2).
5. It SHOULD keep the payment's `epk || ct`, 1601 bytes.
   Once the blob is pruned, delivering it again is the cheapest way to recover a payment the recipient missed (Section 7).

### 6. Scanner

For a blob-form announcement published in block `B`:

```
epk, versioned_hash, index <- ephemeralPubKey[0..33], [33..65], [65..67]
blob <- the blob of block B whose versioned hash is versioned_hash
ct   <- Section 3, from blob at index
then ERC-8441's match, with epk || ct in place of ephemeralPubKey
```

1. **The blob is read.**
   With a blob that a consensus client served for block `B`,
   or that the scanner obtained elsewhere and checked against `versioned_hash`,
   the announcement is decided exactly as the calldata form with the same `epk || ct` would be,
   under ERC-8441 and every other option the recipient takes:
   a match resolves every held announcement of the same payment as in Section 7, item 1, and is reported,
   and anything else is a skip.
2. **No such blob.** If the scanner has block `B`'s blobs and none has `versioned_hash`, the announcement is a skip.
3. **The blob cannot be obtained**, because it was pruned or is not served:
   the announcement is unresolved (Section 7).
   The scanner MUST NOT report a payment for it, and MUST NOT treat it as a skip.
   It is not a match, so no other option acts on it: under ERC-KKKK, for example, it opens no channel.

The view tag is a function of `ss_3`, which needs `ct`,
so a scanner reads the ciphertext of every blob-form announcement it scans before it can decide any of them.

A recipient SHOULD keep, with each payment it matched in the blob form, that payment's `ct`,
or its `ss_3` if the payment opened no channel: `ss_3` gives the payment but not, under ERC-KKKK, its channel key.
Once the blob is pruned, the recipient's keys and the chain no longer recompute them (Security Considerations).

### 7. Unresolved announcements and recovery

A scanner holds each unresolved announcement, with the block it was published in.
A held announcement may be a payment to the recipient or to anyone else:
the scanner reports nothing for it until it is resolved.
An announcement held already, seen again, is held once, from the earlier of its blocks.

A held announcement is resolved by any of the following:

1. **Delivered `epk || ct`.**
   The 1601 bytes of the calldata form's `ephemeralPubKey`, delivered by the sender or by anyone, by any mechanism.
   The scanner tries them against each held announcement with the same `epk`:
   with `ct` in place, the held announcement is a calldata form, and ERC-8441's match decides it.
   On a match the announcement is resolved, and the payment is reported as for the calldata form.
   Every other held announcement of the same payment, i.e., with the same `epk`, `stealthAddress` and view tag, whatever blob it names, is resolved with it.
   Data that does not match MUST NOT resolve anything, and every held announcement stays held.
2. **The calldata form of the same payment.**
   A `schemeId` 3 announcement with the same `stealthAddress`, `epk || ct` and view tag,
   which the sender MAY publish again.
   Its `epk || ct` is tried as in item 1,
   and if it resolves nothing, the announcement is matched as ERC-8441 specifies.
   The scanner MUST report the payment once, whichever form arrives first.
3. **A checked blob.**
   A blob obtained from any source, such as an archive, and checked against `versioned_hash` as EIP-4844 specifies.
   A checked blob decides every held announcement that names it, as Section 6, item 1 does,
   and a match resolves the other held announcements of the same payment as in item 1.
   A blob that fails the check decides nothing.

The scanner does not need to trust whoever delivers the data:
`ss_3` binds `epk` and `ct`, so data other than what the sender used fails ERC-8441's address check,
and a blob authenticates against the versioned hash its block committed to.
A new payment does not resolve an old one: the old payment's stealth key needs the old payment secret.

A payment that resolves held announcements, by any item above or by a blob read under Section 6, item 1,
was first announced in block `B`, the earliest block among them and the announcement that matched.
Under ERC-KKKK, for example, it opens its channel then,
and the scanner scans the channel's memos published since block `B` (ERC-KKKK Section 6),
not since the block of a copy announced later.
A scanner that persists its state SHOULD persist its held announcements,
and each such block `B` until it has scanned the channel's memos from there.
A scanner MAY stop holding an unresolved announcement.
It can then no longer resolve it from delivered `epk || ct`:
only the calldata form of the same payment (item 2), or scanning the announcement again, recovers the payment.
The calldata form then gives only its own block,
so such a scanner scans the channel's memos from the blob form's block if it still has it,
and may otherwise miss the memos sent in between.

### 8. Errors and skips

| condition | behaviour |
|---|---|
| `schemeId` 5 entry empty, or not one byte | no option taken: calldata form (Section 2) |
| `schemeId` 5 entry with bits other than 0 and 1 set | those bits ignored (Section 2) |
| one-byte entry to register with neither bit 0 nor bit 1 set | error, at registration |
| BLOB not set by every value of the entry since forgery became possible | BLOB not used: calldata form (Section 2) |
| `schemeId` 3 with an `ephemeralPubKey` of neither 1601 nor 67 bytes | skip, as ERC-8441 |
| blob form with empty `metadata` | skip |
| blob form whose `epk` is not a valid compressed point | skip |
| blob form whose versioned hash does not start with `0x01` | skip |
| blob form whose `index` is above 4045 | skip |
| a 67-byte `ephemeralPubKey` under any `schemeId` other than 3 | not this ERC's; under `schemeId` 5 a skip (ERC-WWWW Section 9) |
| no blob with the announcement's versioned hash in its block | skip |
| blob that cannot be obtained | unresolved, nothing reported (Section 7) |
| view tag or address check failed, with `ct` read | skip, as ERC-8441 |
| delivered data, or a blob not checked against the versioned hash, that does not match | no change: every held announcement stays held |

No condition here is an error at the scanner:
`announce()` is permissionless, so a scanner that raised on a malformed announcement could be stopped by anyone who published one.

## Rationale

### Why an option for ERC-8441, registered under `schemeId` 5

The blob form changes what a recipient's scanner does with `schemeId` 3 announcements,
and a sender that uses it before the scanner reads it loses the payment:
a scanner that implements ERC-8441 alone skips the blob form.
So the option needs an opt-in the sender can read.
`schemeId` 5 holds no keys and has no entry of its own (ERC-WWWW Section 8),
and ERC-KKKK uses its ERC-6538 slot for another option of ERC-8441 recipients,
so another bit of the same entry carries this one without changing ERC-8441's registration.
One byte keeps the registration to a single storage slot (Cost).

The alternative is a flag in ERC-8441's own registration.
It would need one registration instead of two, but would change ERC-8441's meta-address format.
If ERC-8441 defines such a signal, a sender MAY take it in place of this entry.

Reserved bits are ignored rather than refused,
so a later option does not turn the existing ones off for senders that do not know it.
An entry of any other length takes no option, rather than being read in part,
so two senders cannot reach different decisions from one entry.

### Why one entry for two ERCs

A channel and a ciphertext in a blob are independent:
a recipient may take either, and a wallet may implement either.
ERC-KKKK and this ERC each define one bit of the same entry,
so one registration of one storage slot carries both options,
and neither ERC requires the other.
Both state the entry's rules in the same words,
so every sender reads an entry the same way, whichever of the two ERCs it implements.

### Why the blob form is the same payment

The blob form changes only where `ct` is carried.
If the blob form had its own payment secret, e.g., under its own domain separator,
announcing it again in calldata would be a different payment to a different address,
and the recipient could not recover the original from it.
A new `schemeId` for blob payments would also split a recipient's registrations,
and under ERC-KKKK its channels.
With the same secret, a payment delivered again is the same payment, reported once (Section 7),
the calldata form is always available as a fallback for the same payment,
and a wallet implements one key exchange for both forms.
VB-02 shows the address a blob-only separator would pay.

### Why the view tag still needs the ciphertext

A view tag computed from the ECDH secret alone would let a scanner skip the blobs of announcements whose tag does not match.
It would also let an adversary that solves discrete logarithms compute every recipient's tag for every announcement,
and cut each payment's candidate recipients to about 1 in 256 from the log alone,
where ERC-8441's tag, a function of `ss_3`, tells such an adversary nothing.
It would also make the blob form a different payment from its calldata form.
So a scanner reads every blob-form ciphertext, as it reads every calldata-form one,
and fetches the blob that holds it: up to 128 KiB for a ciphertext alone in its blob.

### Why field elements, byte 0 zero, and a two-byte index

A blob is a sequence of field elements, each below a modulus that is not a power of two.
Writing 31 bytes after a zero byte keeps every field element in range with no reduction and no encoding to undo,
and aligning a ciphertext to field elements means a reader never splits one.
32 bytes per field element, or the zero byte last, puts a field element out of range (VB-01).
An index in field elements fits two bytes for any blob, and lets a ciphertext sit anywhere in a blob shared with other data.

### Why the same block

A scanner has to know where to look.
With the blob in the announcement's block, it fetches that block's blobs and finds the one whose versioned hash the announcement names,
and the blob is retrievable for as long as the announcement is recent.
A blob in another block could be anywhere, and an announcement could name a blob that was never published.
With the blob in the announcing transaction itself, the transaction's own blob versioned hashes name it,
and a contract could check it with the `BLOBHASH` opcode.

### Why an unresolved announcement reports nothing, and wrong data leaves it held

A scanner without the ciphertext cannot tell a payment to its recipient from anyone else's.
Reporting the announcement would report others' payments,
and skipping it would lose the recipient's.
If data that fails to authenticate resolved an announcement as a skip,
anyone could cancel a recipient's recovery by delivering wrong data first,
so only a match, or a blob checked against the versioned hash, resolves one.

### Re-delivery and retention

This section is not normative.

Consensus clients prune a blob after about 18 days (4096 epochs).
If a payment's ciphertext is lost, the payment stays unusable until the ciphertext is recovered,
and under ERC-KKKK so does every memo on the channel it opened.
Hence the blob form needs its own opt-in, and this ERC specifies recovery.
Calldata and event logs are not permanent either:
under [EIP-4444](./eip-4444.md), execution clients may stop serving old history,
and clients have begun to let operators drop the history from before the Merge.
Blobs and calldata differ in how long the data is served and in who keeps it afterwards.

A recipient offline past the window cannot tell which blob-form announcements in the gap are its own.
It learns of a payment off-chain, or by fetching every blob-form ciphertext in the gap from an archive,
which shows the archive nothing about which ones it wanted.
The cheapest recovery is the sender sending `epk || ct` off-chain, over whatever the payment was arranged by.
Announcing the calldata form again also works, but links the two announcements,
which carry the same `epk` and `stealthAddress`, and shows observers a second delivery.
Hence a sender keeps the payment's `epk || ct` (Section 5).
Keeping the 64 bytes of randomness `esk || m` instead would be smaller,
but rebuilding `ct` from `m` needs `ML-KEM.Encaps_internal`,
which FIPS 203 says should not be made available to applications other than for testing.

### Cost

The announcement and registration tables below give Prague figures:
the `gasUsed` of transactions executed under the Prague hardfork rules.
The ERC-5564 announcer and the ERC-6538 registry run their canonical deployed runtime bytecode at their mainnet addresses,
`0x55649E01B5Df198D18D95b5cc5051630cfD45564` and `0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538`.
The `schemeId` 3 and `schemeId` 5 rows use a real payment, meta-address and entry.
The `schemeId` 1 rows use constructed payloads of the same lengths with no zero byte.
The blob-form rows use the real calldata form with `ct` replaced by a placeholder versioned hash and index 0;
the gas depends on the bytes announced, not on what they commit to.

**Announcement**, a standalone `announce()` call:

| schemeId | `ephemeralPubKey` + `metadata` | calldata | gas | pricing rule | vs classical |
|---|---|---|---|---|---|
| 1 (classical) | 34 B | 292 B | 28313 | standard | 1.00x |
| 3 (calldata form) | 1602 B | 1860 B | 88170 | EIP-7623 floor | 3.11x |
| 3 (calldata form with token metadata) | 1658 B | 1892 B | 89390 | EIP-7623 floor | 3.16x |
| 3 (blob form) | 68 B | 324 B | 29169 | standard | 1.03x |
| 3 (blob form with token metadata) | 124 B | 356 B | 30001 | standard | 1.06x |

The calldata form's receipts equal the EIP-7623 calldata floor exactly: 21000 plus 10 per calldata token.
So execution is not charged, and the figure is set by calldata size alone.
The blob form's receipts are above their floors and pay the standard rate.
The ratios therefore compare two pricing rules, and any calldata repricing will move them.

The blob form's announcement gas falls by about two thirds, and leaves the calldata floor.
A separate local Anvil test publishes one ciphertext in a real blob transaction with the announcement.
The transaction used 29181 execution gas and 131072 blob gas on local Prague and BPO2 (Blob Parameter Only 2) nodes.
That sample uses a real versioned hash and index 1, so its calldata differs from the placeholder-hash rows above.
The measurements are recorded in `harness/channel-reuse/measured.json`.

The blob is paid for separately, in blob gas:
<!-- gas-external: EIP-4844 GAS_PER_BLOB, priced by the blob fee market -->
EIP-4844 charges 131072 blob gas per blob at the blob base fee, which moves with demand for blobs,
so a publisher can amortize that charge across 80 ciphertexts when it fills a blob.
The measured transaction carries one ciphertext and pays the full charge.
These runs do not estimate batching efficiency or mainnet blob prices.

**Registration**, a first-time `registerKeys` call with a fresh registrant:

| schemeId | entry | vs schemeId 1's 66 B | gas |
|---|---|---|---|
| 1 (classical) | 66 B meta-address | 1.00x | 115310 |
| 3 | 1634 B meta-address, ERC-8441's | 24.76x | 1240259 |
| 5 | 1 B: the options | 0.02x | 47181 |

ERC-6538 writes the entry to contract storage, one slot per 32 bytes.
Storage writes make up most of this cost, and it is paid once per recipient.
A recipient taking the option pays the `schemeId` 3 row, which ERC-8441 already requires,
and the one-slot `schemeId` 5 row, which also covers ERC-KKKK's option.

## Backwards Compatibility

This ERC needs no consensus change, no new opcode and no new contract.
It uses EIP-4844 blobs as EIP-4844 specifies them, the canonical ERC-5564 announcer and the canonical ERC-6538 registry.
It changes nothing in an ERC-8441 calldata-form announcement, registration, match or spend.
A scanner that implements ERC-8441 and not this ERC skips the blob form,
so a sender uses it only with a recipient that has taken the option (Section 2).

## Test Cases

Conformance vectors for this ERC are in the file below.
Each row states the requirement it pins, its inputs and the expected output,
and, where a mistake is likely, the wrong output it distinguishes.

| file | rows | what it pins |
|---|---|---|
| [`vectors/section-5.json`](../assets/eip-BBBB/vectors/section-5.json) | 5 | Sections 3 to 7: the blob layout, the blob form, which form an announcement is, the scanner, and recovery |

| row | what it pins |
|---|---|
| VB-01 | the layout: 51 field elements, byte 0 zero, the 13 padding bytes, every field element below the modulus |
| VB-02 | the 67-byte blob form, and that its payment, address and view tag are the calldata form's |
| VB-03 | which form a `schemeId` 3 announcement is, by length, version and index, and that the blob form is `schemeId` 3's alone |
| VB-04 | the scanner reads `ct` at the index and matches as ERC-8441 does; no blob in the block is a skip; an unobtainable blob is held |
| VB-05 | recovery: delivered `epk \|\| ct`, the calldata form announced again, and an archived blob each resolve a held announcement once, scanned from its block; wrong data leaves it held |

The rows use one ERC-8441 payment, V5-14 of ERC-KKKK's vectors, and VB-04 gives its recipient's keys.
The recipient's ML-KEM-1024 key is that of a decapsulation case in NIST's Automated Cryptographic Validation Protocol (ACVP) test data for FIPS 203.
ACVP gives that key only in expanded form,
so VB-04 also gives `ss_pq` for an implementation that holds keys as `(d, z)` seeds.
The recipient also takes ERC-KKKK's channel option,
so VB-02, VB-04 and VB-05 also give the channel key, VB-04 and VB-05 the first memo on the channel,
and VB-05 checks that a payment resolved late opens its channel then, scanned from the block the payment was first announced in,
also when the calldata form resolves it.
A scanner without that option checks the rest of each row.

The versioned hashes in these vectors are placeholders; generating the vectors does not require a KZG setup.
The transaction harness separately computes real commitments and verifies blob or cell proofs with c-kzg 2.1.8.
It checks that the announced hash and index reconstruct the original opening's `epk || ct` from the returned blob.
The reference check is also tested with wrong indices against an unchanged blob.

```
VB-02  an ERC-8441 payment, its ct in VB-01's blob at field element 7
       ephemeralPubKey = 02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27   epk
                         010f533dab9598cc1cdb57f7e51f4bc0bdd30c9d55afe0179be2b87a27726b75     versioned hash (placeholder)
                         0007                                                                 index 7          67 B
       stealthAddress  = 6b22737460657d298afef09fcd8a714fa65f6150     metadata = b0
       ss_3            = 7347651b1db71d68bf911711196d441d335d2398bb38d015b6c3f0d1bfe01a75     as the calldata form
       k_pairwise      = 6b0926bd189d47959999305bedb434d284ee715af660c91df50a80af0503eb36     as the calldata form, under ERC-KKKK
```

## Security Considerations

### Seed recovery ends when the blob is pruned

For a payment in the calldata form, a recipient's seed and the chain recompute everything it needs to spend.
For a payment in the blob form they do so only while the blob is retrievable:
after that, `ss_3`, and with it the stealth key, need `ct` from someone who kept it.
A recipient that restores from its seed alone, after the window, finds its blob-form payments unresolved (Section 7),
and spends them only once the sender, an archive or its own backup supplies the ciphertext.
Hence Section 6 asks a recipient to keep each matched payment's `ct`, or the `ss_3` of a payment that opened no channel,
and the BLOB option is the recipient's decision.

### A recipient offline past the window

A recipient whose scanner was offline for longer than the blob's retention cannot tell which blob-form announcements in the gap are its own,
because the view tag needs `ct`.
It holds every one of them,
and learns of its payments only when the ciphertexts are delivered,
or by fetching every blob in the gap from an archive, which shows the archive nothing about which it wanted.
A sender learns that a recipient missed a payment only off-chain.

### Announcements naming no blob, and held-announcement cost

Anyone can publish a blob-form announcement, cheaply.
While the window is open, one naming a blob not in its block is a skip, after one lookup of the block's blobs.
Once the window has passed, a scanner cannot tell such an announcement from a real one,
and holds it: about a hundred bytes of public data, and one comparison of `epk` for each delivered `epk || ct`.
A scanner MAY bound what it holds, e.g., by dropping the oldest,
at the cost of no longer resolving what it dropped from delivered data alone (Section 7).

### What the blob shows

The blob form hides nothing the calldata form shows, and adds the blob transaction:
its sender's account, its blob fee, the blob's versioned hash and the index, and the other data in the blob.
A sender that sends its own blob transaction links its account to the payment's announcement,
as a sender that sends its own announcement already does.
Payments from several senders in one blob show that they were collected together.
A calldata form announced again later carries the same `epk` and address, which links the two and shows a second delivery.
A scanner that obtains the blob of every blob-form announcement it scans shows a blob server only that it scans the blob form;
one that fetches a single blob, e.g., after a sender's message, shows interest in that blob.
The entry is public: it shows that the recipient's scanner reads the blob form,
which may say something about its wallet, and nothing about who pays it.

### Downgrade

Anyone who can keep a sender from reading the recipient's entry makes it pay in the calldata form,
which costs more and loses nothing.

### Forged entries

An adversary who can forge the authorization of a recipient's entry, usually a secp256k1 signature, can replace the entry.
An entry that clears BLOB makes senders pay in the calldata form, which costs more and loses nothing.
An entry that sets BLOB makes senders pay in a form the recipient's scanner skips,
and each such payment is lost once its blob is pruned, unless its ciphertext is delivered again.
Section 2, item 7 has a sender use a bit only if every value of the entry since forgery became possible sets it.
A forged entry that sets a bit the recipient cleared in that time is one such value that does not,
so a forged entry can at most have the effect of clearing bits.
ERC-8441's meta-address under `schemeId` 3 can be replaced in the same way, which is outside this ERC.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
