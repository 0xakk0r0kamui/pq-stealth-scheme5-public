---
eip: KKKK
title: Pairwise channels from ERC-8441 payments
description: Every ERC-8441 payment to a recipient that opts in also opens a pairwise channel for schemeId 5 memos
author: namnc (@namnc)
discussions-to: <ethereum-magicians thread, to be opened>
status: Draft
type: Standards Track
category: ERC
created: 2026-12-16
requires: 5564, 6538, 8441, WWWW
---

## Abstract

This ERC specifies an option a recipient of [ERC-8441](./eip-8441.md) `schemeId` 3 payments can take,
by setting one bit of a one-byte entry it registers with [ERC-6538](./eip-6538.md).
With the option, every `schemeId` 3 payment to the recipient also opens a pairwise channel:
both parties derive a channel key from the same hybrid secp256k1 and ML-KEM-1024 exchange as the payment's secret,
under a different domain separator.
The sender can then pay the recipient again with [ERC-WWWW](./eip-WWWW.md)'s `schemeId` 5 memos, of one byte each.
The announcement is unchanged, and nothing on-chain marks a payment as an opening.

ERC-8441 itself is unchanged.
A sender or scanner that implements ERC-8441 alone interoperates with one that implements this ERC,
and a sender sends memos only to a recipient that has taken the option.
[ERC-BBBB](./eip-BBBB.md) defines another bit of the same entry, for carrying ERC-8441 ciphertexts in blobs.
Each of the two ERCs can be implemented without the other.

## Motivation

The ciphertext is almost all of an ERC-8441 announcement:
1568 of its 1602 bytes, which puts its gas on the [EIP-7623](./eip-7623.md) calldata floor at about three times a classical announcement's (Cost).

An ERC-8441 payment already performs a hybrid key exchange with its recipient.
Deriving a channel key from the same exchange gives the payer and the recipient a channel
without a second public-key operation, a second ciphertext, or a second registration,
and a payer that pays the same recipient again announces one byte instead of 1602.
That removes the ciphertext from every later payment to the same recipient,
but not from the first, and not from payments to recipients who are paid once.
ERC-BBBB moves the ciphertext of those payments to a blob.

A channel changes what a recipient's scanner has to do,
so a sender needs to know the recipient has taken the option before it sends a memo.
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

This document restates the parts of ERC-8441 it depends on, at parameter set ML-KEM-1024.
ERC-8441 is normative for them.

### 2. The options entry

A recipient registered under `schemeId` 3 takes options by registering with ERC-6538:

```
registerKeys(5, entry)
entry = options                                                                      1 B

bit 0, 0x01   CHANNEL   opens a channel from every schemeId 3 payment it matches,
                        and scans the channel for ERC-WWWW memos   (this ERC, Sections 3 to 6)
bit 1, 0x02   BLOB      reads schemeId 3 payments in the blob form                 (ERC-BBBB)
```

ERC-BBBB defines BLOB, and states items 1 to 4 and 7 in the same words.

1. A registrant MUST set at least one of bits 0 and 1 of a one-byte entry, and every other bit to zero.
   It takes no option by registering the empty entry.
2. A reader reads a one-byte entry bit by bit, and MUST ignore every bit other than 0 and 1.
3. An entry of any other length, the empty entry included, takes no option.
   A reader MUST NOT read part of a longer entry.
4. A recipient MUST set a bit only if its scanner meets the specification the bit names.
5. A sender MUST NOT send ERC-WWWW memos on a channel opened by a payment to a recipient
   unless the recipient's entry sets CHANNEL,
   and the recipient has registered no `schemeId` 3 meta-address since the opening, the same one included.
   A sender that does not find CHANNEL pays under ERC-8441 alone,
   and one that finds a later registration pays with a new opening.
6. A recipient who clears CHANNEL, clears the entry, or registers `schemeId` 3 keys again
   SHOULD keep scanning its open channels for memos sent before the sender saw the change,
   some of which may be included after it.
7. An ERC-6538 entry is usually authorized by a secp256k1 key, as the registering account or through a signature,
   and a quantum computer can forge either.
   Once a sender considers such forgery possible, it MUST NOT use an option
   unless every value the entry has held since before that point sets it,
   as the registry's `StealthMetaAddressSet` events for the entry show,
   or the sender can authenticate the changes by other means.
   A forged entry can then only turn options off (Security Considerations).

The entry carries no key: the keys are the recipient's ERC-8441 keys, registered under `schemeId` 3 (Section 3).
`schemeId` 5 has no entry of its own (ERC-WWWW Section 8), so this ERC and ERC-BBBB use its slot.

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
Under ERC-BBBB the announcement may carry `ct` in a blob instead.
Every input to the combiner stays the same, and so does the channel key below.

If the recipient's entry sets CHANNEL, the payment is the channel's **opening**, and the sender also computes

```
k_pairwise  = hybrid_combine("pq-stealth/pairwise/v1",
                             ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek)        32 B
```

A sender that may pay the recipient again keeps the channel as ERC-WWWW Section 4 specifies:
the recipient's `spending_pk`, the next counter, 1, and its chain key `c_1`, in place of `k_pairwise`.
The opening is the payment at counter 0, so the channel's memos start at counter 1 (ERC-WWWW Section 3).
A sender MUST NOT send a memo on the channel before the opening is in a finalized block,
so that every memo follows its opening on-chain, even across a reorganisation.
ERC-WWWW Section 4, item 3 then counts from the opening, at counter 0.
A sender that keeps the channel SHOULD keep the opening's `epk || ct`, 1601 bytes, with it,
so that it can deliver the opening again to a recipient who missed it (Rationale).
They are public, and without the recipient's keys they do not give the channel key.

### 6. Opening, scanner

The scanner matches the `schemeId` 3 announcement as ERC-8441 specifies:

```
epk        <- ephemeralPubKey[0..33];  ct <- ephemeralPubKey[33..1601]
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
An opening for a channel it already holds, live or retired, is a replay:
the scanner MUST NOT report the payment again, and MUST NOT reset the channel (ERC-WWWW Section 6).
An opening for a channel it does not hold opens it, whether it is the first delivery of that opening or a later one.
A scanner that opens a channel later than the opening's block,
e.g., once the opening's ciphertext is delivered again,
MUST then scan the channel's memos published since that block, in order (ERC-WWWW Section 6).
The view tag and the address are those of `ss_3`, not of `k_pairwise`,
so the match is exactly ERC-8441's, and adds one hash per matched payment.
A scanner MUST NOT open a channel from an announcement that did not match,
e.g., because a decapsulation or a view tag succeeded:
a ciphertext addressed to someone else decapsulates without error.

The channel option meets ERC-WWWW Section 2 as follows:

1. **Same inputs.** `k_pairwise` is a 32-byte digest, and `spending_pk` is the first field of the `schemeId` 3 meta-address.
2. **Secrecy.** `k_pairwise` stays secret as long as either ML-KEM-1024 or secp256k1 ECDH does (Security Considerations).
   The sender encapsulated to the recipient's registered keys,
   so only the recipient, or a holder of its tracking key, can derive `k_pairwise`.
   The recipient learns nothing about the sender: no key, account or registration.
3. **Independence.** `ss_3` and `k_pairwise` are outputs of one hash under different domain separators,
   so neither gives the other.
   Disclosing one payment's `ss_3`, e.g., to show an auditor that payment, does not disclose the channel.
   A fresh `esk` and fresh encapsulation randomness give a fresh key, and the same `epk || ct` gives the same key.
4. **Consent.** The CHANNEL bit, with no `schemeId` 3 registration since the opening (Section 2).
5. **Recovery.** The scanner needs only its tracking key, its meta-address and the opening's `epk || ct`,
   from the announcement or delivered again.
   The earliest a memo on the channel can be published is the opening's block.

### 7. Errors and skips

| condition | behaviour |
|---|---|
| `schemeId` 5 entry empty, or not one byte | no option taken: no memo (Section 2) |
| `schemeId` 5 entry with bits other than 0 and 1 set | those bits ignored (Section 2) |
| one-byte entry to register with neither bit 0 nor bit 1 set | error, at registration |
| CHANNEL not set by every value of the entry since forgery became possible | CHANNEL not used: no memo (Section 2) |
| `schemeId` 3 meta-address registered since the opening, the same one included | no memo on that channel; the next payment is a new opening (Section 2) |
| opening not yet in a finalized block | no memo yet (Section 5) |
| opening matched, CHANNEL not set by the recipient | the payment alone; no channel, no memo |
| opening for a channel already held | the channel unchanged, the payment not reported again (Section 6) |
| view tag or address check failed | skip, and no channel is opened (Section 6) |

No condition here is an error at the scanner:
`announce()` is permissionless, so a scanner that raised on a malformed announcement could be stopped by anyone who published one.

## Rationale

### Why an option for ERC-8441, registered under `schemeId` 5

A channel changes what a recipient's scanner does with `schemeId` 3 payments,
and a sender that sends memos before the scanner scans the channel loses them.
So the option needs an opt-in the sender can read.
`schemeId` 5 holds no keys and has no entry of its own (ERC-WWWW Section 8),
and the CHANNEL option is exactly whether a recipient accepts `schemeId` 5 memos,
so its ERC-6538 slot carries the option without changing ERC-8441's registration.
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
ERC-BBBB and this ERC each define one bit of the same entry,
so one registration of one storage slot carries both options,
and neither ERC requires the other.
Both state the entry's rules in the same words,
so every sender reads an entry the same way, whichever of the two ERCs it implements.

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

### Re-delivery and key rotation

This section is not normative.

If a recipient cannot obtain an opening's ciphertext,
the opening's own payment and every memo on its channel stay unusable until it does.
Calldata and event logs are not kept forever:
under [EIP-4444](./eip-4444.md), execution clients may stop serving old history,
and clients have begun to let operators drop the history from before the Merge.
Under ERC-BBBB the ciphertext is in a blob, which is pruned after about 18 days.
Hence a sender that keeps a channel keeps the opening's `epk || ct` (Section 5),
and can send it to a recipient who missed it, off-chain or by announcing the same payment again.
Section 6 opens the channel from a later delivery as from the first,
and treats a delivery for a channel the scanner already holds as a replay.

A channel keeps paying the `spending_pk` its opening paid,
and whoever held the tracking key at the opening can derive the channel key.
Hence a recipient who registers `schemeId` 3 keys again ends its channels:
each sender that sees the registration stops sending memos on its channel,
and its next payment opens a new one (Section 2, item 5).
Rotating keys, e.g., after a key leaked or to end a delegation, then moves later memos to the new keys too.
A registration of the same keys counts as well,
so that changing keys and changing them back cannot revive channels the recipient may have stopped scanning.
The recipient keeps scanning the old channels for memos sent before each sender saw the change (Section 2, item 6).

### Cost

These are Prague figures, measured by the same harness and against the same contracts as ERC-WWWW's (ERC-WWWW, Cost),
with the ERC-6538 registry at its mainnet address, `0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538`.
The `schemeId` 3 and `schemeId` 5 rows use a real payment, meta-address and entry.
The `schemeId` 1 rows use constructed payloads of the same lengths with no zero byte.

**Announcement**, a standalone `announce()` call:

| schemeId | `ephemeralPubKey` + `metadata` | calldata | gas | pricing rule | vs classical |
|---|---|---|---|---|---|
| 1 (classical) | 34 B | 292 B | 28313 | standard | 1.00x |
| 3 (the opening) | 1602 B | 1860 B | 88170 | EIP-7623 floor | 3.11x |
| 3 (the opening with token metadata) | 1658 B | 1892 B | 89390 | EIP-7623 floor | 3.16x |
| 5 (memo, after an opening) | 1 B | 228 B | 26961 | standard | 0.95x |

The opening's receipts equal the EIP-7623 calldata floor exactly: 21000 plus 10 per calldata token.
So execution is not charged, and the figure is set by calldata size alone.
The other receipts are above their floors and pay the standard rate.
The ratios therefore compare two pricing rules, and any calldata repricing will move them.

**Registration**, a first-time `registerKeys` call with a fresh registrant:

| schemeId | entry | vs schemeId 1's 66 B | gas |
|---|---|---|---|
| 1 (classical) | 66 B meta-address | 1.00x | 115310 |
| 3 | 1634 B meta-address, ERC-8441's | 24.76x | 1240259 |
| 5 | 1 B: the options | 0.02x | 47181 |

ERC-6538 writes the entry to contract storage, one slot per 32 bytes.
Storage writes make up most of this cost, and it is paid once per recipient.
A recipient taking the option pays the `schemeId` 3 row, which ERC-8441 already requires,
and the one-slot `schemeId` 5 row, which also covers ERC-BBBB's option.

**Payment end to end**, for native ETH only:

| schemeId | announce | fund | spend | total gas |
|---|---|---|---|---|
| 3 (the opening) | 88170 | 21000 | 21000 | 130170 |
| 5 (each memo after it) | 26961 | 21000 | 21000 | 68961 |

## Backwards Compatibility

This ERC needs no consensus change, no new opcode and no new contract.
It uses the canonical [ERC-5564](./eip-5564.md) announcer and the canonical ERC-6538 registry.
It changes nothing in an ERC-8441 announcement, registration, match or spend.
An ERC-8441 sender or scanner that does not implement this ERC interoperates with one that does:
its payments open channels it never uses, and its scans ignore the channel key.

## Test Cases

Conformance vectors for this ERC are in the file below.
Each row states the requirement it pins, its inputs and the expected output,
and, where a mistake is likely, the wrong output it distinguishes.

| file | rows | what it pins |
|---|---|---|
| [`vectors/section-4.json`](../assets/eip-KKKK/vectors/section-4.json) | 11 | Sections 2 to 6: the options entry, the recipient's keys, the channel key and its inputs, the opening, matching it, and replays |

| row | what it pins |
|---|---|
| V5-09 | the options entry: each bit, ignored bits, and lengths other than one byte |
| V5-10 | the recipient's keys, deterministic in the seed, with NIST's `ek` |
| V5-11, V5-12, V5-12a to V5-12c | the channel key: its domain separator, its input order, and that `ct`, `viewing_pk_ec` and `epk` are each bound |
| V5-13 | the opening is ERC-8441's announcement, unchanged, and its channel key is not its payment secret |
| V5-14, V5-15 | the announced address decides an opening, and a view-tag mismatch or implicit rejection opens nothing |
| V5-16 | a replayed opening opens one channel and reports no second payment, and delivers the channel again to a scanner that missed it |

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

V5-12's channel key is the one ERC-WWWW's rows start from.

```
V5-14  an opening, to V5-10's viewing key with the KEM key of ACVP decapsulation tcId 96
       epk             = 02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27
       stealthAddress  = 6b22737460657d298afef09fcd8a714fa65f6150     metadata = b0
       ss_3            = 7347651b1db71d68bf911711196d441d335d2398bb38d015b6c3f0d1bfe01a75
       k_pairwise      = 6b0926bd189d47959999305bedb434d284ee715af660c91df50a80af0503eb36
       first memo      = df9b4d2c0228e5ae35e58fd09d61a30a993a5f13     metadata = 2c       counter 1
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

### Unmarked openings, and what the entry shows

Every `schemeId` 3 payment to a recipient with CHANNEL opens a channel and none is marked,
so an observer cannot tell which `schemeId` 3 payments opened channels that carry memos.
The entry is public: it shows that the recipient's scanner opens channels,
which may say something about its wallet, and nothing about who pays it.

### Delegated scanning

A scanning service given the tracking key matches every `schemeId` 3 payment,
so it derives every channel key and sees every memo to the recipient on those channels, with its timing and count.
That includes every later memo on channels opened while it held the key,
until the recipient registers its keys again:
each sender that sees the registration then opens a new channel (Section 2, item 5),
and the service follows only the memos sent before.
ERC-WWWW states what it can do with a channel key (ERC-WWWW, Security Considerations).

A recipient can delegate less by handing a service single channels from chosen counters (ERC-WWWW Section 6) and keeping the tracking key.
The service then sees the memos on those channels from those counters on, and no opening, no other channel and no earlier memo.
Such a delegation also ends when the recipient registers its keys again,
since each sender then stops sending on its channel.

### Forward secrecy and the tracking key

The tracking key and an opening give the opening's channel key (Section 6, item 5),
so whoever holds the tracking key can walk every channel's chain from its start
and find every memo on it, whatever the channel state has erased.
The forward secrecy of ERC-WWWW's channel state therefore holds for state kept without the tracking key:
a sender's channels, which no tracking key gives,
channels handed over to a service or a new device,
and backups of channel state alone.
A device that holds the tracking key beside its channel state,
as a scanner that matches openings does,
gets no forward secrecy from the chain:
whoever compromises it finds every memo on every channel.

### Channel flooding

Every matched payment opens a channel,
so anyone can make a recipient with CHANNEL open a channel at the cost of one `schemeId` 3 payment (ERC-WWWW, Security Considerations).
A `schemeId` 3 announcement that does not match costs a scanner what ERC-8441 already costs it, and opens nothing.

### Sender randomness

The openings of a sender rely on its random number generator, as ERC-8441's payments do.

### Downgrade

A recipient registered under `schemeId` 1 as well as `schemeId` 3
can be paid under `schemeId` 1 by any sender,
and that payment has no post-quantum announcement privacy and opens no channel.
ERC-8441's rules on scheme selection apply.
Anyone who can keep a sender from reading the recipient's entry makes it pay with no channel,
which costs more and loses nothing.

### Forged entries

An adversary who can forge the authorization of a recipient's entry, usually a secp256k1 signature, can replace the entry.
An entry that clears CHANNEL makes senders pay with no channel, which costs more and loses nothing.
An entry that sets CHANNEL makes senders send memos the recipient does not scan,
and the recipient finds them only if it later takes the option and scans the channel from its opening (ERC-WWWW Section 6).
Section 2, item 7 has a sender use a bit only if every value of the entry since forgery became possible sets it.
A forged entry that sets a bit the recipient cleared in that time is one such value that does not,
so a forged entry can at most have the effect of clearing bits.
ERC-8441's meta-address under `schemeId` 3 can be replaced in the same way, which is outside this ERC.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
