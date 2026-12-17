---
eip: KKKK
title: Channel and blob options for ERC-8441
description: Two opt-in options for ERC-8441 schemeId 3 recipients, a pairwise channel from every payment and a ciphertext carried in a blob
author: namnc (@namnc)
discussions-to: <ethereum-magicians thread, to be opened>
status: Draft
type: Standards Track
category: ERC
created: 2026-12-16
requires: 4844, 5564, 6538, 8441, WWWW
---

## Abstract

This ERC specifies two options a recipient of [ERC-8441](./eip-8441.md) `schemeId` 3 payments can take,
each by setting one bit of a one-byte entry it registers with [ERC-6538](./eip-6538.md).

- **The channel option.** Every `schemeId` 3 payment to the recipient also opens a pairwise channel:
  both parties derive a channel key from the same hybrid secp256k1 and ML-KEM-1024 exchange as the payment's secret,
  under a different domain separator.
  The sender can then pay the recipient again with [ERC-WWWW](./eip-WWWW.md)'s `schemeId` 5 memos, of one byte each.
  The announcement is unchanged, and nothing on-chain marks a payment as an opening.
- **The blob option.** A `schemeId` 3 announcement can carry its 1568-byte ciphertext in an [EIP-4844](./eip-4844.md) blob,
  and announce 67 bytes in its place.
  The payment, its address, its view tag and its channel are unchanged.
  A blob is pruned after about 18 days,
  so this ERC also specifies what a scanner does with an announcement whose blob it cannot obtain:
  it holds the announcement, reports nothing for it,
  and resolves it once anyone delivers a ciphertext that authenticates against it.

ERC-8441 itself is unchanged.
A sender or scanner that implements ERC-8441 alone interoperates with one that implements this ERC,
and a sender uses an option only with a recipient that has taken it.

## Motivation

The ciphertext is almost all of an ERC-8441 announcement:
1568 of its 1602 bytes, which puts its gas on the [EIP-7623](./eip-7623.md) calldata floor at about three times a classical announcement's (Cost).
Each option reduces this cost in a different way.

An ERC-8441 payment already performs a hybrid key exchange with its recipient.
Deriving a channel key from the same exchange gives the payer and the recipient a channel
without a second public-key operation, a second ciphertext, or a second registration,
and a payer that pays the same recipient again announces one byte instead of 1602.
That removes the ciphertext from every later payment to the same recipient,
but not from the first, and not from payments to recipients who are paid once.

Blob space is priced apart from calldata and is meant for data that has to be available for a while, not forever.
A ciphertext a recipient decapsulates once is such data,
as long as a recipient who misses the window can still recover its payment.

Both change what a recipient's scanner has to do,
so a sender needs to know the recipient has taken them before it relies on them.
One registered byte tells the sender, without changing ERC-8441's own registration.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

### 1. Notation

The notation is ERC-WWWW's Section 1, and:

- `SHA3-256` is SHA3-256 (FIPS 202).
- `ECDH(k, P).x` is the 32-byte big-endian x-coordinate of `k·P` on secp256k1.
- `H(ss)`, `view_tag(ss)` and `address(·)` are as defined in ERC-WWWW Section 1, which takes them from ERC-8441.
- `0^n` is `n` zero bytes, and `u16be(i)` is the 2-byte big-endian encoding of `i`.
- A blob, a field element, `BLS_MODULUS`, `FIELD_ELEMENTS_PER_BLOB` (4096) and the versioned hash are EIP-4844's.
  A blob is 4096 field elements of 32 bytes each, `blob[32j..32j+32]` being field element `j`,
  each read as a big-endian integer that MUST be below `BLS_MODULUS`.
  A versioned hash is `0x01 || SHA256(commitment)[1..32]`, for the blob's KZG commitment.
- The **calldata form** is ERC-8441's announcement, `announce(3, address(ss_3), epk || ct, view_tag(ss_3))`,
  with a 1601-byte `ephemeralPubKey`.

This document restates the parts of ERC-8441 it depends on, at parameter set ML-KEM-1024.
ERC-8441 is normative for them.

### 2. The options entry

A recipient registered under `schemeId` 3 takes options by registering with ERC-6538

```
registerKeys(5, entry)
entry = options                                                                      1 B

bit 0, 0x01   CHANNEL   opens a channel from every schemeId 3 payment it matches,
                        and scans the channel for ERC-WWWW memos          (Sections 3 to 6)
bit 1, 0x02   BLOB      reads schemeId 3 payments in the blob form       (Sections 7 to 11)
```

1. A registrant MUST set at least one of bits 0 and 1, and MUST set every other bit to zero.
2. A reader reads a one-byte entry bit by bit, and MUST ignore every bit other than 0 and 1.
3. An entry of any other length, the empty entry included, takes no option.
   A reader MUST NOT read part of a longer entry.
4. A recipient MUST set a bit only if its scanner meets the sections the bit names.
5. A sender MUST NOT send ERC-WWWW memos on a channel opened by a payment to a recipient unless the recipient's entry sets CHANNEL,
   and MUST NOT pay a recipient in the blob form unless its entry sets BLOB.
   A sender that finds neither pays in the calldata form under ERC-8441 alone.
6. A recipient who clears a bit, or the entry, SHOULD keep scanning what it took on before the change:
   its open channels for memos sent before the sender read the new entry,
   and its held announcements (Section 11).
7. An ERC-6538 entry is usually authorized by a secp256k1 key, as the registering account or through a signature,
   and a quantum computer can forge either.
   Once a sender considers such forgery possible, it MUST NOT use an option
   unless the current entry sets it and an entry the sender read before that point also set it,
   or the sender can authenticate the change by other means.
   A forged entry can then only make the sender pay in the calldata form (Security Considerations).

The entry carries no key: the keys are the recipient's ERC-8441 keys, registered under `schemeId` 3 (Section 3).
`schemeId` 5 has no entry of its own (ERC-WWWW Section 8), so this ERC uses its slot.

### 3. Keys

ML-KEM-1024 is as specified in FIPS 203:

- Key generation starts from the 64-byte seed `(d, z)`: `(ek, dk) = ML-KEM.KeyGen_internal(d, z)` (FIPS 203 Algorithm 16).
- Encapsulation is FIPS 203 `ML-KEM.Encaps(ek)` (Algorithm 20).
  The deterministic `ML-KEM.Encaps_internal(ek, m)` (Algorithm 17) is used only in the test vectors (Test Cases).
- Decapsulation is FIPS 203 `ML-KEM.Decaps(dk, ct)`, or `ML-KEM.Decaps_internal` on a `dk` expanded from `(d, z)`.
  ML-KEM rejects implicitly:
  a well-formed ciphertext that was not intended for `dk` decapsulates to a pseudorandom value, not to an error.

The recipient's keys are its ERC-8441 keys, registered under `schemeId` 3:

```
seed     = spending_seed(32) || viewing_ec_seed(32) || kem_seed(64)       key generation, 128 B
kem_seed = d(32) || z(32)
meta     = spending_pk(33) || viewing_pk_ec(33) || ek(1568)               registerKeys(3, meta), 1634 B
tracking = viewing_ec(32) || d(32) || z(32)                               96 B
```

`spending_pk` is the key ERC-WWWW's channels pay (ERC-WWWW Section 2).
Key generation, the meta-address checks and the tracking key are ERC-8441's,
including its rules that the three seed components are independent
and that key generation fails if `spending_seed` equals `viewing_ec_seed`, `d` or `z`.

### 4. Combiner

```
hybrid_combine(DS, ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek)
    = SHA3-256(DS || ss_ec || ss_pq || epk || ct || viewing_pk_ec || ek)               32 B

ss_3       = hybrid_combine("pq-stealth/hybrid-payment/v1", ...)      ERC-8441's payment secret
k_pairwise = hybrid_combine("pq-stealth/pairwise/v1", ...)            the channel key
```

Both calls take the same six inputs.

1. `ss_ec` MUST be the 32-byte x-coordinate alone.
2. `epk` and `viewing_pk_ec` MUST be their 33-byte compressed encodings.
   `ct` MUST be the 1568-byte ML-KEM ciphertext,
   and `ek` the 1568-byte encapsulation key as registered.
3. The input order MUST be exactly as shown,
   with `DS` first,
   and the output MUST be the full 32-byte digest.

Every field has a fixed length, so plain concatenation encodes the inputs unambiguously.

The combiner is ERC-8441's,
and has the shape of `KeyCombineCCA_H` in National Institute of Standards and Technology (NIST) Special Publication (SP) 800-227 §4.6.3 (an instance of Eq. (15)):

| SP 800-227 input | here | role |
|---|---|---|
| `K1`, `K2` | `ss_ec`, `ss_pq` | the two shared secrets |
| `c1` | `epk` | the ECDH "ciphertext": the sender's ephemeral public key |
| `c2` | `ct` | the ML-KEM ciphertext |
| `ek1` | `viewing_pk_ec` | the ECDH "encapsulation key": the recipient's viewing key |
| `ek2` | `ek` | the ML-KEM encapsulation key |
| `domain_sep` | `DS` | names the output |

It departs from the exact shape in three ways:
`DS` comes first rather than last;
the inputs are concatenated rather than given as a list,
which SP 800-227 §4.6.2 allows when the encoding is unambiguous;
and it is a bare hash, not SP 800-56C's one-step key derivation function (KDF), which prefixes a 32-bit counter.
With the hash modelled as a random oracle,
hashing both shared secrets together with both ciphertexts yields a KEM that is indistinguishable under adaptive chosen-ciphertext attack (IND-CCA)
if either component KEM is IND-CCA,
and the two domain separators make `ss_3` and `k_pairwise` independent outputs of it.

### 5. Opening, sender

The sender pays as ERC-8441 specifies:

```
esk, epk    <- a fresh secp256k1 key pair, drawn from a CSPRNG
ss_ec       = ECDH(esk, viewing_pk_ec).x                                      32 B
(ct, ss_pq) = ML-KEM-1024.Encaps(ek)                                1568 B / 32 B
ss_3        = hybrid_combine("pq-stealth/hybrid-payment/v1",
                             ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek)        32 B
announce(3, address(ss_3), epk || ct, view_tag(ss_3)); pay the address
```

Each payment needs a fresh `esk` and fresh encapsulation randomness, as ERC-8441 requires.
If `H(ss_3)` fails, the sender discards both and draws again, as ERC-8441 does.
In the blob form, the announcement carries `ct` in a blob instead (Section 9); nothing else changes.

If the recipient's entry sets CHANNEL, the payment is the channel's **opening**, and the sender also computes

```
k_pairwise  = hybrid_combine("pq-stealth/pairwise/v1",
                             ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek)        32 B
```

A sender that may pay the recipient again keeps the channel as ERC-WWWW Section 4 specifies:
`k_pairwise`, the recipient's `spending_pk`, and the next counter, 1.
The opening is the payment at counter 0, so the channel's memos start at counter 1 (ERC-WWWW Section 3).
A sender that keeps the channel SHOULD keep the opening's `epk || ct`, 1601 bytes, with it,
so that it can deliver the opening again (Section 11).
They are public, and keeping them exposes nothing beyond the channel key the sender already holds.

### 6. Opening, scanner

The scanner matches the `schemeId` 3 announcement as ERC-8441 specifies:

```
epk        <- ephemeralPubKey[0..33];  ct <- ephemeralPubKey[33..1601]     (blob form: Section 10)
ss_ec      <- ECDH(viewing_ec, epk).x
ss_pq      <- ML-KEM-1024.Decaps(dk, ct)                 dk expanded from (d, z)
ss_3       <- hybrid_combine("pq-stealth/hybrid-payment/v1",
                             ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek)
if view_tag(ss_3) != metadata[0]:                skip
if address(spending_pk + H(ss_3)·G) != stealthAddress:  skip
match (stealthAddress, ss_3), counter 0
```

The combiner takes `viewing_pk_ec` and `ek` from the registered meta-address.
Before scanning, a scanner SHOULD recompute `viewing_ec·G` and `ek` from the tracking key
and compare them with the registered values.
Otherwise a corrupted tracking key fails silently, and matches nothing.

A scanner whose recipient sets CHANNEL, on a match, also computes `k_pairwise` as in Section 5
and adds the channel, with `spending_pk`, to the channels it scans for ERC-WWWW memos (ERC-WWWW Sections 5 and 6).
It reports the payment once, as ERC-8441 requires.
An opening for a channel it already holds is a replay:
the scanner MUST NOT report the payment again, and MUST NOT reset the channel (ERC-WWWW Section 6).
An opening for a channel it does not hold opens it, whether it is the first delivery of that opening or a later one.
The view tag and the address are those of `ss_3`, not of `k_pairwise`,
so the match is exactly ERC-8441's, and adds one hash per matched payment.
A scanner MUST NOT open a channel from an announcement that did not match,
for example because a decapsulation or a view tag succeeded:
a ciphertext addressed to someone else decapsulates without error.

The channel option meets ERC-WWWW Section 2 as follows:

1. **Same inputs.** `k_pairwise` is a 32-byte digest, and `spending_pk` is the first field of the `schemeId` 3 meta-address.
2. **Secrecy.** `k_pairwise` stays secret as long as either ML-KEM-1024 or secp256k1 ECDH does (Security Considerations).
   The sender encapsulated to the recipient's registered keys,
   so only the recipient, or a holder of its tracking key, can derive `k_pairwise`.
   The recipient learns nothing about the sender: no key, account or registration.
3. **Independence.** `ss_3` and `k_pairwise` are outputs of one hash under different domain separators,
   so neither gives the other.
   Disclosing one payment's `ss_3`, for example to show an auditor that payment, does not disclose the channel.
   A fresh `esk` and fresh encapsulation randomness give a fresh key, and the same `epk || ct` gives the same key.
4. **Consent.** The CHANNEL bit (Section 2).
5. **Recovery.** The scanner needs only its tracking key, its meta-address and the announcement,
   and in the blob form the ciphertext (Section 11).
   The earliest a memo on the channel can be published is the opening's block.

### 7. Blob layout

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

### 8. The blob form

```
announce(3, address(ss_3), epk || versioned_hash || u16be(index), view_tag(ss_3))
ephemeralPubKey = epk(33) || versioned_hash(32) || index(2)                        67 B
```

1. `stealthAddress`, `epk` and `metadata` are the calldata form's,
   including [ERC-5564](./eip-5564.md)'s optional token metadata after the view tag.
2. `versioned_hash` is the versioned hash of the blob that carries `ct`.
   Its first byte MUST be `0x01`.
3. `index` is the field element at which `ct` starts (Section 7).

Under `schemeId` 3, a 1601-byte `ephemeralPubKey` is the calldata form and a 67-byte one is the blob form.
The blob form is defined under `schemeId` 3 only.
Every input to the combiner is the calldata form's,
so the payment secret `ss_3`, the stealth address, the view tag and `k_pairwise` are too.

### 9. Blob-form sender

1. The sender MUST make the payment as Section 5 specifies,
   and MUST NOT change any input to the combiner for the blob form.
2. It places `ct` in a blob as Section 7 specifies, and computes the blob's versioned hash as EIP-4844 specifies.
3. The blob MUST be carried by a transaction included in the same block as the announcement.
   The announcing transaction SHOULD carry it.
4. It MUST NOT use the blob form unless the recipient's entry sets BLOB (Section 2).
5. It SHOULD keep the payment's `epk || ct`, as Section 5 recommends for an opening.
   Once the blob is pruned, delivering it again is the cheapest way to recover a payment the recipient missed (Section 11).

### 10. Blob-form scanner

For a blob-form announcement published in block `B`:

```
epk, versioned_hash, index <- ephemeralPubKey[0..33], [33..65], [65..67]
blob <- the blob of block B whose versioned hash is versioned_hash
ct   <- Section 7, from blob at index
then Section 6 with epk || ct in place of ephemeralPubKey
```

1. **The blob is read.**
   With a blob that a consensus client served for block `B`,
   or that the scanner obtained elsewhere and checked against `versioned_hash`,
   the announcement is decided exactly as the calldata form with the same `epk || ct` would be:
   a match reports the payment at counter 0 and, with CHANNEL, opens its channel (Section 6), and anything else is a skip.
2. **No such blob.** If the scanner has block `B`'s blobs and none has `versioned_hash`, the announcement is a skip.
3. **The blob cannot be obtained**, because it was pruned or is not served:
   the announcement is unresolved (Section 11).
   The scanner MUST NOT report a payment for it or open a channel from it,
   and MUST NOT treat it as a skip.

The view tag is a function of `ss_3`, which needs `ct`,
so a scanner reads the ciphertext of every blob-form announcement it scans before it can decide any of them.

A recipient SHOULD keep, with each payment it matched in the blob form, that payment's `ct` or its `ss_3`.
Once the blob is pruned, the recipient's keys and the chain no longer recompute them (Security Considerations).

### 11. Unresolved announcements and recovery

A scanner holds each unresolved announcement, with the block it was published in.
A held announcement may be a payment to the recipient or to anyone else:
the scanner reports nothing for it and opens no channel from it until it is resolved.
An announcement held already, published again, is held once, from its first block.

A held announcement is resolved by any of the following:

1. **Delivered `epk || ct`.**
   The 1601 bytes of the calldata form's `ephemeralPubKey`, delivered by the sender or by anyone, by any mechanism.
   The scanner tries them against each held announcement with the same `epk`:
   with `ct` in place, the held announcement is a calldata form, and Section 6 decides it.
   On a match the announcement is resolved, and the payment is reported and the channel opened as for the calldata form.
   Data that does not match MUST NOT resolve anything, and every held announcement stays held.
2. **The calldata form of the same payment.**
   A `schemeId` 3 announcement with the same `stealthAddress`, `epk || ct` and view tag,
   which the sender MAY publish again.
   It is matched as Section 6 specifies,
   and its `epk || ct` is also tried as in item 1.
   Section 6's replay rules apply across the two forms:
   the payment is reported once, and the channel opened once, whichever arrives first.
3. **A checked blob.**
   A blob obtained from any source, such as an archive, and checked against `versioned_hash` as EIP-4844 specifies.
   A checked blob decides every held announcement that names it, as Section 10, item 1 does.
   A blob that fails the check decides nothing.

The scanner does not need to trust whoever delivers the data:
`ss_3` binds `epk` and `ct`, so data other than what the sender used fails Section 6's address check,
and a blob authenticates against the versioned hash its block committed to.
A new payment does not resolve an old one: the old payment's stealth key needs the old payment secret.

A scanner that opens a channel by resolving an announcement MUST then scan the channel's memos published since block `B`,
in order (ERC-WWWW Section 6).
A scanner MAY stop holding an unresolved announcement.
It can then no longer resolve it from delivered `epk || ct`:
only the calldata form of the same payment (item 2), or scanning the announcement again, recovers the payment.

### 12. Errors and skips

| condition | behaviour |
|---|---|
| `schemeId` 5 entry empty, or not one byte | no option taken: calldata form, and no memo (Section 2) |
| `schemeId` 5 entry with bits other than 0 and 1 set | those bits ignored (Section 2) |
| entry to register with neither bit 0 nor bit 1 set | error, at registration |
| option set by an entry change the sender read after forgery became possible | option not used: calldata form (Section 2) |
| opening matched, CHANNEL not set by the recipient | the payment alone; no channel, no memo |
| opening for a channel already held | the channel unchanged, the payment not reported again (Section 6) |
| view tag or address check failed | skip, and no channel is opened (Section 6) |
| `schemeId` 3 with an `ephemeralPubKey` of neither 1601 nor 67 bytes | skip, as ERC-8441 |
| blob form with empty `metadata` | skip |
| blob form whose `epk` is not a valid compressed point | skip |
| blob form whose versioned hash does not start with `0x01` | skip |
| blob form whose `index` is above 4045 | skip |
| a 67-byte `ephemeralPubKey` under any `schemeId` other than 3 | not this ERC's; under `schemeId` 5 a skip (ERC-WWWW Section 9) |
| no blob with the announcement's versioned hash in its block | skip |
| blob that cannot be obtained | unresolved, nothing reported (Section 11) |
| delivered data, or a blob not checked against the versioned hash, that does not match | no change: every held announcement stays held |

No condition here is an error at the scanner:
`announce()` is permissionless, so a scanner that raised on a malformed announcement could be stopped by anyone who published one.

## Rationale

### Why options for ERC-8441, registered under `schemeId` 5

Both options change what a recipient's scanner does with `schemeId` 3 payments,
and a sender relying on either before the scanner does it loses the payment:
a memo on a channel nobody scans, or a blob-form payment a scanner skips.
So each needs an opt-in the sender can read.
`schemeId` 5 holds no keys and has no entry of its own (ERC-WWWW Section 8),
and the CHANNEL option is exactly whether a recipient accepts `schemeId` 5 memos,
so its ERC-6538 slot carries the options without changing ERC-8441's registration.
One byte keeps the registration to a single storage slot (Cost).

The alternative is a flag in ERC-8441's own registration.
It would need one registration instead of two, but would change ERC-8441's meta-address format.
If ERC-8441 defines such a signal, a sender MAY take it in place of this entry.

Reserved bits are ignored rather than refused,
so a later option does not turn the existing ones off for senders that do not know it.
An entry of any other length takes no option, rather than being read in part,
so two senders cannot reach different decisions from one entry.

### Why every `schemeId` 3 payment opens a channel, with no signal on-chain

An opening that had to be marked, by a flag or a separate `schemeId`,
would show observers which payments start a channel,
and would make a sender choose between a plain payment and an opening before it knew whether it would pay again.
Deriving the channel key from every `schemeId` 3 payment costs a scanner one hash per payment it matched,
costs a sender one hash per payment,
and leaves the announcement byte for byte ERC-8441's.
A sender that implements only ERC-8441 interoperates unchanged: its payments open channels it never uses.
On the other hand, a scanner opens a channel per matched payment,
including payments from senders that never send on the channel (Security Considerations).

### Why a hybrid, and why ERC-8441's primitives

ML-KEM is new, and so are its implementations.
With the ECDH half, recovering `k_pairwise` needs both secrets.
Against a classical adversary the channel is as hard to open as today's ECDH,
and against a quantum adversary as hard as ML-KEM-1024 alone.
Taking the key from the same exchange as the payment adds no public-key operation on either side,
and only the domain separator of the combiner differs from ERC-8441's,
so a wallet implements the exchange once.

### Why the blob form is the same payment

The blob form changes only where `ct` is carried.
If the blob form had its own payment secret, for example under its own domain separator,
announcing it again in calldata would be a different payment to a different address,
and the recipient could not recover the original from it.
A new `schemeId` for blob payments would also split a recipient's registrations and channels.
With the same secret, re-delivery is Section 6's replay,
the calldata form is always available as a fallback for the same payment,
and a wallet implements one key exchange for both forms.
VB-02 shows the address a blob-only separator would pay.

### Why the view tag still needs the ciphertext

A view tag computed from the ECDH secret alone would let a scanner skip the blobs of announcements whose tag does not match.
It would also let an adversary that solves discrete logarithms compute every recipient's tag for every announcement,
and cut each payment's candidate recipients to about 1 in 256 from the log alone,
where ERC-8441's tag, a function of `ss_3`, tells such an adversary nothing.
It would also make the blob form a different payment from its calldata form.
So a scanner reads every blob-form ciphertext, which is the bandwidth the calldata form already costs it.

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

### Re-delivery, retention and key rotation

This section is not normative.

Consensus clients prune a blob after about 18 days (4096 epochs).
If an opening's ciphertext is lost,
the opening's own payment and every memo on its channel stay unusable until the ciphertext is recovered.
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
Hence a sender keeps the payment's `epk || ct` (Sections 5 and 9).
Keeping the 64 bytes of randomness `esk || m` instead would be smaller,
but rebuilding `ct` from `m` needs `ML-KEM.Encaps_internal`,
which FIPS 203 says should not be made available to applications other than for testing.

`k_pairwise` depends only on the opening,
so a recipient who registers new `schemeId` 3 keys keeps every open channel:
new openings use the new keys, and existing channels continue under their existing keys.
The converse is that rotating keys does not end what a delegated scanner already holds (Security Considerations).

### Cost

These are Prague figures, measured by the same harness and against the same contracts as ERC-WWWW's (ERC-WWWW, Cost),
with the ERC-6538 registry at its mainnet address, `0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538`.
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
| 5 (memo, after an opening) | 1 B | 228 B | 26961 | standard | 0.95x |

The calldata form's receipts equal the EIP-7623 calldata floor exactly: 21000 plus 10 per calldata token.
So execution is not charged, and the figure is set by calldata size alone.
The other receipts are above their floors and pay the standard rate.
The ratios therefore compare two pricing rules, and any calldata repricing will move them.

The blob form's announcement gas falls by about two thirds, and leaves the calldata floor.
The blob is paid for separately, in blob gas:
<!-- gas-external: EIP-4844 GAS_PER_BLOB, priced by the blob fee market and not measured here -->
EIP-4844 charges 131072 blob gas per blob at the blob base fee, which moves with demand for blobs,
so a payment pays 1/80 of that when 80 ciphertexts share a blob, and all of it when it is alone.
This repository does not measure it.

**Registration**, a first-time `registerKeys` call with a fresh registrant:

| schemeId | entry | vs schemeId 1's 66 B | gas |
|---|---|---|---|
| 1 (classical) | 66 B meta-address | 1.00x | 115310 |
| 3 | 1634 B meta-address, ERC-8441's | 24.76x | 1240259 |
| 5 | 1 B: the options | 0.02x | 47181 |

ERC-6538 writes the entry to contract storage, one slot per 32 bytes.
Storage writes make up most of this cost, and it is paid once per recipient.
A recipient taking either option pays the `schemeId` 3 row, which ERC-8441 already requires,
and the one-slot `schemeId` 5 row.

**Payment end to end**, for native ETH only:

| schemeId | announce | fund | spend | total gas |
|---|---|---|---|---|
| 3 (the opening, calldata form) | 88170 | 21000 | 21000 | 130170 |
| 5 (each memo after it) | 26961 | 21000 | 21000 | 68961 |

## Backwards Compatibility

This ERC needs no consensus change, no new opcode and no new contract.
It uses EIP-4844 blobs as EIP-4844 specifies them, the canonical ERC-5564 announcer and the canonical ERC-6538 registry.
It changes nothing in an ERC-8441 calldata-form announcement, registration, match or spend.
An ERC-8441 sender or scanner that does not implement this ERC interoperates with one that does:
its payments open channels it never uses, and its scans ignore the channel key.
A scanner that implements ERC-8441 and not this ERC skips the blob form,
which is why a sender needs the recipient's BLOB option (Section 2).

## Test Cases

Conformance vectors for this ERC are in the two files below.
Each row states the requirement it pins, its inputs and the expected output,
and, where a mistake is likely, the wrong output it distinguishes.

| file | rows | what it pins |
|---|---|---|
| [`vectors/section-4.json`](../assets/eip-KKKK/vectors/section-4.json) | 11 | Sections 2 to 6: the options entry, the recipient's keys, the channel key and its inputs, the opening, matching it, and replays |
| [`vectors/section-5.json`](../assets/eip-KKKK/vectors/section-5.json) | 5 | Sections 7 to 11: the blob layout, the blob form, which form an announcement is, the scanner, and recovery |

| row | what it pins |
|---|---|
| V5-09 | the options entry: each bit, ignored bits, and lengths other than one byte |
| V5-10 | the recipient's keys, deterministic in the seed, with NIST's `ek` |
| V5-11, V5-12, V5-12a to V5-12c | the channel key: its domain separator, its input order, and that `ct`, `viewing_pk_ec` and `epk` are each bound |
| V5-13 | the opening is ERC-8441's announcement, unchanged, and its channel key is not its payment secret |
| V5-14, V5-15 | the announced address decides an opening, and a view-tag mismatch or implicit rejection opens nothing |
| V5-16 | a replayed opening opens one channel and reports no second payment, and delivers the channel again to a scanner that missed it |
| VB-01 | the layout: 51 field elements, byte 0 zero, the 13 padding bytes, every field element below the modulus |
| VB-02 | the 67-byte blob form, and that its payment, address, view tag and channel key are the calldata form's |
| VB-03 | which form a `schemeId` 3 announcement is, by length, version and index, and that the blob form is `schemeId` 3's alone |
| VB-04 | the scanner reads `ct` at the index and matches as Section 6 does; no blob in the block is a skip; an unobtainable blob is held |
| VB-05 | recovery: delivered `epk \|\| ct`, the calldata form announced again, and an archived blob each resolve a held announcement once; wrong data leaves it held |

ML-KEM-1024 values come from NIST's Automated Cryptographic Validation Protocol (ACVP) test data for FIPS 203,
and each row that uses one names its ACVP test case.
Every other value follows from this document.

- Encapsulation is pinned through `Encaps_internal`.
  The rows fix `m` and use `ML-KEM.Encaps_internal(ek, m)`,
  so they pin `ct`, `ss_pq`, `ss_3` and the channel key.
  A sender using `ML-KEM.Encaps(ek)` opens different,
  equally valid channels.
  Every scanner-side vector applies to it unchanged.
- ML-KEM's edge cases are NIST's own.
  V5-15 takes an ACVP `modified ciphertext` case,
  so implicit rejection is checked against NIST's expected value,
  and V5-14 and V5-16 a `valid decapsulation` case.
  ACVP gives those keys only in expanded form,
  so the rows also give `ss_pq` for an implementation that holds keys as `(d, z)` seeds.
- The versioned hash is a placeholder.
  Computing a KZG commitment needs EIP-4844's trusted setup, which neither the generator nor the reference carries.

V5-12's channel key is the one ERC-WWWW's rows start from.

```
VB-02  V5-14's payment, its ct in VB-01's blob at field element 7
       ephemeralPubKey = 02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27   epk
                         0144b28f1608bbed387bfd79cfe4896dc4b5b5580f34850ab468937d6bf37d7b     versioned hash (placeholder)
                         0007                                                                 index 7          67 B
       stealthAddress  = 6b22737460657d298afef09fcd8a714fa65f6150     metadata = b0
       ss_3            = 7347651b1db71d68bf911711196d441d335d2398bb38d015b6c3f0d1bfe01a75     as V5-14
       k_pairwise      = 6b0926bd189d47959999305bedb434d284ee715af660c91df50a80af0503eb36     as V5-14
```

## Security Considerations

### A channel is no stronger than its opening

A quantum adversary can compute `ss_ec` for every opening and every registered viewing key,
so `k_pairwise` relies entirely on `ss_pq`,
which relies on ML-KEM-1024's IND-CCA security and the combiner of Section 4.
Conversely, if ML-KEM-1024 is broken classically, `ss_ec` keeps `k_pairwise` secret from a classical adversary.
Breaking one opening opens every memo on its channel, past and future,
while breaking one ERC-8441 payment without a channel opens one payment (ERC-WWWW, Security Considerations).

### KEM anonymity is assumed

The ERC-6538 registry gives an adversary every candidate encapsulation key.
If an ML-KEM-1024 ciphertext revealed which `ek` it was intended for,
every payment, and with it every channel, could be linked to its recipient without decrypting anything.
This ERC therefore assumes that ML-KEM-1024 is ANO-CCA
(anonymous under chosen-ciphertext attack) as well as IND-CCA,
as ERC-8441 does and for the reasons it gives.
FIPS 203 does not claim anonymity.
The blob form changes nothing here: a blob is public, and so is the ciphertext in calldata.

### Unmarked openings, and what the entry shows

Every `schemeId` 3 payment to a recipient with CHANNEL opens a channel and none is marked,
so an observer cannot tell which `schemeId` 3 payments opened channels that carry memos.
The entry is public: it shows that the recipient's scanner opens channels or reads the blob form,
which may say something about its wallet, and nothing about who pays it.

### Delegated scanning

A scanning service given the tracking key matches every `schemeId` 3 payment,
so it derives every channel key and sees every memo to the recipient on those channels, with its timing and count.
That includes every future memo on channels opened while it held the key:
replacing the tracking key stops it from opening new channels, not from following existing ones,
which end only when every sender opens a new channel.
ERC-WWWW states what it can do with a channel key (ERC-WWWW, Security Considerations).

### Channel flooding

Every matched payment opens a channel,
so anyone can make a recipient with CHANNEL open a channel at the cost of one `schemeId` 3 payment (ERC-WWWW, Security Considerations).
A `schemeId` 3 announcement that does not match costs a scanner what ERC-8441 already costs it, and opens nothing.

### Sender randomness

The openings of a sender rely on its random number generator, as ERC-8441's payments do.

### Seed recovery ends when the blob is pruned

For a payment in the calldata form, a recipient's seed and the chain recompute everything it needs to spend.
For a payment in the blob form they do so only while the blob is retrievable:
after that, `ss_3`, and with it the stealth key and the channel, need `ct` from someone who kept it.
A recipient that restores from its seed alone, after the window, finds its blob-form payments unresolved (Section 11),
and spends them only once the sender, an archive or its own backup supplies the ciphertext.
Hence Section 10 asks a recipient to keep each matched payment's `ct` or `ss_3`,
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
A scanner MAY bound what it holds, for example by dropping the oldest,
at the cost of no longer resolving what it dropped from delivered data alone (Section 11).

### What the blob shows

The blob form hides nothing the calldata form shows, and adds the blob transaction:
its sender's account, its blob fee, the blob's versioned hash and the index, and the other data in the blob.
A sender that sends its own blob transaction links its account to the payment's announcement,
as a sender that sends its own announcement already does.
Payments from several senders in one blob show that they were collected together.
A calldata form announced again later carries the same `epk` and address, which links the two and shows a second delivery.
A scanner that obtains the blob of every blob-form announcement it scans shows a blob server only that it scans the blob form;
one that fetches a single blob, for example after a sender's message, shows interest in that blob.

### Downgrade

A recipient registered under `schemeId` 1 as well as `schemeId` 3
can be paid under `schemeId` 1 by any sender,
and that payment has no post-quantum announcement privacy and opens no channel.
ERC-8441's rules on scheme selection apply.
Anyone who can keep a sender from reading the recipient's entry makes it pay in the calldata form with no channel,
which costs more and loses nothing.

### Forged entries

An adversary who can forge the authorization of a recipient's entry, usually a secp256k1 signature, can replace the entry.
An entry that clears a bit makes senders pay in the calldata form, which costs more and loses nothing.
An entry that sets a bit can lose payments.
With BLOB set, senders pay in a form the recipient's scanner skips,
and each such payment is lost once its blob is pruned, unless its ciphertext is delivered again.
With CHANNEL set, senders send memos the recipient does not scan,
and it finds them only if it later takes the option and scans the channel from its opening (ERC-WWWW Section 6).
Section 2, item 7 has a sender ignore bits set after forgery became possible,
so a forged entry can at most have the effect of clearing bits.
ERC-8441's meta-address under `schemeId` 3 can be replaced in the same way, which is outside this ERC.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
