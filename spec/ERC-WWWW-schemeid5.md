---
eip: WWWW
title: Stealth payments on pairwise channels
description: One-byte ERC-5564 schemeId 5 memos that pay a recipient from a 32-byte key both parties already share, however it was established
author: namnc (@namnc)
discussions-to: <ethereum-magicians thread, to be opened>
status: Draft
type: Standards Track
category: ERC
created: 2026-11-01
requires: 5564
---

## Abstract

[ERC-5564](./eip-5564.md) defines stealth addresses and a `schemeId` namespace.
In each of its schemes, every announcement carries the material a recipient needs to find the payment:
an ephemeral public key under `schemeId` 1,
and under [ERC-8441](./eip-8441.md)'s `schemeId` 3 a hybrid secp256k1 and ML-KEM-1024 encapsulation of about 1.6 kB.
This ERC specifies `schemeId` 5, stealth payments on a pairwise channel:
a sender and a recipient who already share a 32-byte key, the channel key,
and the recipient's secp256k1 spending public key.
Each payment on the channel, a memo, announces only ERC-5564's one-byte view tag,
and costs less gas than a classical announcement.
From the key and a counter, both parties derive a fresh payment secret for each memo
using only SHA-256, with nothing on the wire that names the counter.

`schemeId` 5 does not specify how the channel key is established.
It states what any method of establishing the key has to guarantee (Section 2),
and works the same way for every such method.
[ERC-KKKK](./eip-KKKK.md) specifies one method: a recipient that opts in under ERC-8441 opens a channel from every `schemeId` 3 payment it receives,
and as long as ML-KEM-1024 holds, an adversary who later gains a quantum computer
still cannot tell from the announcement log who received any memo on such a channel.
A key agreed in another way, for example in person or in an authenticated session between the two parties, can be used in the same way.

The scheme protects the announcement layer only.
Each stealth address is still an ordinary externally owned account (EOA) controlled by a secp256k1 key,
so spending stays vulnerable to a quantum attacker.
It uses the deployed ERC-5564 announcer as it is, with no protocol change and no new contract.
The sender and the recipient each have to keep a channel key and a counter per channel.

| | `schemeId` 5 |
|---|---|
| channel key | 32 B, from any source that meets Section 2; ERC-KKKK derives one from every `schemeId` 3 payment |
| each payment | a memo: 1 B, the view tag |
| registration | none of its own; a key source may define one (ERC-KKKK registers a 1 B options entry) |
| spending | secp256k1 Elliptic Curve Digital Signature Algorithm (ECDSA) from a plain EOA |

## Motivation

As defined in ERC-5564, stealth-address announcements are public, permanent, and centralized in one contract.
ERC-8441 moves the announcement layer to a post-quantum key-encapsulation mechanism (KEM).
Each of its announcements carries a 1568-byte ML-KEM ciphertext
and costs about 3.1 times the gas of a classical announcement.
ML-KEM has no small ciphertext and no cheap partial check,
so each per-payment exchange costs 1568 bytes to publish and a decapsulation to scan.

Many payments go to a recipient the sender has paid before, e.g., salaries, subscriptions or regular suppliers.
For these payments the key exchange does not need to be repeated:
after one exchange both parties share a secret,
and a pseudorandom function (PRF) over a counter gives each later payment a fresh secret.
Its announcement then carries only the one-byte view tag.

The way the key is established can change without changing the payments,
for example to a cheaper or stronger key exchange, or to a new way of carrying a ciphertext.
This ERC therefore specifies only what a payment on a channel is and how both parties keep the channel,
and leaves the key exchange to other specifications.

On the other hand, both parties have to keep state, a channel has no forward secrecy,
and an observer can tell memos from other announcements.
A sender that cannot keep state pays under a per-payment scheme instead.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

### 1. Common definitions

Notation:

- `a || b` is byte concatenation, and `x[i..j]` is bytes `i` (inclusive) to `j` (exclusive) of `x`.
- `u256be(b)` reads 32 bytes as an unsigned integer, most significant byte first.
  `u128be(i)` is the integer `i` as 16 bytes, most significant byte first.
- `n` is the order of the secp256k1 group and `G` is its generator.
  A valid scalar is an integer `k` with `0 < k < n`.
  A secp256k1 private scalar MUST be encoded as a 32-byte big-endian integer in this range.
- Points use the compressed encoding of Standards for Efficient Cryptography 1 (SEC1): 33 bytes with tag `0x02` or `0x03`.
  `uncompressed(P)` is the 65-byte SEC1 form `0x04 || x || y`.
- `SHA256` is SHA-256 as specified in Federal Information Processing Standard (FIPS) 180-4,
  and `keccak256` is Ethereum's original Keccak-256.
- Domain separators are ASCII strings used as written, with no length prefix and no terminator.

**Offset and view tag.** From a 32-byte payment secret `ss`:

```
base = SHA256("pq-stealth/offset/v1" || ss)
if 0 < u256be(base) < n:  H(ss) = u256be(base)
else:                     fail

view_tag(ss) = SHA256("pq-stealth/view-tag/v1" || ss)[0..1]                   1 B
```

Sender and recipient MUST both run exactly this procedure.
An implementation MUST NOT reduce `base` mod `n` or derive another candidate.
On failure, the sender skips that counter (Section 4),
and a scanner skips the announcement (Section 9).
As `base` is out of range with probability below 2^-127,
test vectors reach the failure by supplying `base` directly (Test Cases).

The stealth key pair and its address keep ERC-5564's structure:

```
stealth_pk          = spending_pk + H(ss)·G
stealth_sk          = (spending_sk + H(ss)) mod n
address(stealth_pk) = keccak256(uncompressed(stealth_pk)[1..65])[12..32]
```

These definitions are ERC-8441's, and differ from ERC-5564's `schemeId` 1 in four ways:

1. The hashed secret is a payment secret (Section 3), not the ECDH shared point.
2. ERC-5564's hash function `h` is fixed as SHA-256 under the domain separator `"pq-stealth/offset/v1"`.
3. ERC-5564 takes the view tag from the first byte of the digest that also becomes the scalar.
   Here the view tag is a separate digest under its own domain separator.
4. ERC-5564 uses the digest as the scalar with no range check.
   Here the range check above yields a valid scalar or fails.

### 2. Channels

A channel runs from a **sender**, who pays, to a **recipient**, who is paid.
Both parties hold

- `k_pairwise`, the 32-byte channel key, and
- `spending_pk`, the recipient's secp256k1 spending public key, whose secret key `spending_sk` only the recipient holds.

The sender also keeps a counter (Section 4) and the recipient's scanner a window (Section 5).
A channel runs in one direction.
Two parties who pay each other use one channel each way, with independent keys.

This ERC does not specify how `k_pairwise` is established, or how the sender learns `spending_pk`.
Whatever provides them is the channel's **key source**, for example a key exchange or a key agreed out of band.
For every key source, the following MUST hold:

1. **Same inputs.** Both parties hold the same `k_pairwise` and `spending_pk`.
2. **Secrecy.** Only the two parties, and whoever either of them delegates to, can derive `k_pairwise`.
   A channel is no stronger than its key source,
   and a key source that is meant for use with this ERC MUST state against which adversaries `k_pairwise` stays secret.
3. **Independence.** `k_pairwise` MUST NOT be derivable from any other secret the key source uses or publishes,
   such as the payment secret of a payment that carried the key exchange, nor give one.
   Two channels MUST have independent keys,
   and one key MUST NOT serve two channels, including the two directions between the same parties.
4. **Consent.** A sender MUST NOT send a memo on a channel unless it knows that the recipient scans that channel for memos,
   and that `spending_pk` is still the recipient's spending key.
   The key source specifies how the sender knows this:
   under ERC-KKKK the recipient registers an option and keeps the keys the channel was opened to,
   and two parties who agree a key out of band agree on this at the same time.
   A memo on a channel nobody scans is a lost payment,
   and so may be a memo to a spending key the recipient has replaced, e.g., because it leaked.
5. **Recovery.** A key source SHOULD let the recipient recover `k_pairwise` if it loses its state,
   for example by recomputing it from its own keys and data that stays retrievable.
   Otherwise a recipient who loses the key loses every memo on the channel, unless the sender pays again.

ERC-KKKK derives `k_pairwise` from every ERC-8441 `schemeId` 3 payment to a recipient that opts in,
and its `spending_pk` is the recipient's ERC-8441 spending key.
That payment, the opening, belongs to `schemeId` 3, and is announced, matched and spent under its rules.

### 3. Payment secrets

The memo at counter `i ≥ 1` uses the payment secret

```
ss_i = SHA256("pq-stealth/pairwise-payment/v1" || k_pairwise || u128be(i))     32 B
```

and derives its stealth key pair and address from `ss_i` and `spending_pk`, as in Section 1.
Counter 0 is never a memo:
a key source whose key comes with a payment, such as ERC-KKKK's opening, already has that payment,
and leaving counter 0 out keeps it from having a second secret derived from `k_pairwise`.
Spending uses secp256k1 ECDSA from an ordinary EOA,
so it needs no new verifier and no consensus change.

```
memo, counter i = 1, 2, ...:
  sender    : announce(5, address(ss_i), empty, view_tag(ss_i)); pay the address      (Section 4)
  scanner   : for each channel, compare the view tag, then the address,
              of ss_c for each counter c in the channel's window                       (Section 5)
  recipient : stealth_sk = (spending_sk + H(ss_i)) mod n                               (Section 7)
```

### 4. Sender

The sender keeps, for each channel, `k_pairwise`, `spending_pk`, and the next unused counter, starting at 1.
For each memo it takes the next unused counter `i`, derives `ss_i` (Section 3)
and `address` from it and `spending_pk` (Section 1),
calls ERC-5564 `announce(5, address, ephemeralPubKey, view_tag(ss_i))` with an empty `ephemeralPubKey`,
and pays `address`.
The `stealthAddress` argument MUST be `address`, because scanners compare against it.
The sender MAY append ERC-5564's token metadata after the view tag.

1. A sender MUST use each counter at most once, in increasing order.
   A repeated counter repeats the stealth address,
   which links the two payments on-chain and puts both on one key.
2. Before broadcasting the memo at counter `i`, the sender MUST persist `i + 1` as the next unused counter.
   This prevents the sender from reusing `i` after a crash.
   If the sender crashes after the write and never broadcasts the memo, it leaves a gap at `i`.
   The scanner's window still covers later memos that satisfy item 3 (Section 5).
3. A sender MUST NOT send the memo at counter `i` unless `i ≤ f + SCAN_LOOKAHEAD`,
   where `f` is the highest counter whose memo is in a finalized block, 0 if none is,
   and `i < p + SCAN_LOOKAHEAD` for every counter `p` whose memo it sent and that may still be included.
   Otherwise a scanner can miss memo `i` if the memos above `f` never land,
   or miss memo `p` if `i` lands first.
   A sender at this bound waits for its memos to be finalized, or establishes a new channel.
4. If `H(ss_i)` fails (Section 1), the sender skips counter `i` and uses `i + 1`.
5. A counter MUST be less than 2^128 - 1, so that the next counter still fits in 16 bytes.

A sender MAY keep more than one channel to the same recipient.
A sender that loses a channel's state, or may have, MUST NOT guess its counter,
and SHOULD establish a new channel.
A sender SHOULD also establish a new channel after a long period without memos,
since a scanner MAY stop scanning an idle channel (Section 6).

### 5. Scanner

A scanner processes each announcement under `schemeId` 5 whose `ephemeralPubKey` is empty
and whose `metadata` is non-empty (Section 8).
It keeps, for each channel it receives on,
`h`, the highest counter it has matched,
and which counters in `(h - SCAN_LOOKAHEAD, h]` it has matched.
A channel starts with `h = 0` and counter 0 matched.
The channel's window is every counter `c` with

```
c ≥ 1,   h - SCAN_LOOKAHEAD < c ≤ h + SCAN_LOOKAHEAD,   and c not yet matched
SCAN_LOOKAHEAD = 20
```

A memo matches a channel at counter `c` in its window if

```
view_tag(ss_c) == metadata[0]   and   address(spending_pk + H(ss_c)·G) == stealthAddress
```

On a match the scanner reports the payment `(stealthAddress, ss_c)`, records `c` as matched,
and sets `h` to `c` if `c` is greater.
A scanner MUST NOT report a memo that matches no channel.
A scanner MUST try every counter in the window of every channel it keeps live,
and MAY try more: a larger `SCAN_LOOKAHEAD`, or counters below the window.
The counters above `h` absorb gaps the sender left (Section 4),
and those below `h` find memos included out of order.

The address comparison decides a match.
The one-byte view tag only lets a scanner skip the offset,
the point arithmetic and the address hash for 255 of 256 candidates.
The view tag depends only on the channel key and the counter,
so a scanner MAY derive each channel's window of view tags once
and look each memo's `metadata[0]` up in it.
A memo then costs one lookup per channel,
plus an address derivation for each window entry whose tag matches, about 1 in 256.
A scanner MAY instead derive each window's addresses in advance and look each memo's `stealthAddress` up,
which costs one lookup per memo whatever the number of channels.

`announce()` is permissionless, so anyone can replay a real announcement.
The window's matched counters keep a replayed memo from being reported twice,
and a scanner SHOULD also deduplicate matches by stealth address.

### 6. Channel state

**Adding a channel.** A scanner adds a channel when its key source gives it one.
A scanner MUST NOT add a channel it already holds:
a key it already holds, given again, changes nothing,
and MUST NOT reset the channel's `h` or matched counters.

**Late keys.** A scanner can obtain a key after memos on it were published,
for example from an ERC-KKKK opening whose ciphertext was delivered again (ERC-KKKK Section 6), or from a backup.
A scanner that adds a channel MUST then scan the memos published since the earliest point a memo on it could have been,
which the key source states (for ERC-KKKK, the opening's block),
in the order they were published, with the window of Section 5.

**Roles.** The channel key is symmetric,
so a sender's own memos match the sender's own derivation.
A wallet that both sends and receives MUST keep the channels it sends on
apart from the channels it scans,
and MUST NOT match memos against a channel it sends on.
Otherwise it reports a memo it sent as a memo it received.
Persisted channel state SHOULD record which of the two roles it belongs to,
and an implementation MUST NOT restore it into the other role.

**Idle channels.** A scanner MAY stop deriving the window of a channel that has had no memo for a period of its choosing.
A scanner that does so MUST NOT present the channel to its user as live,
and SHOULD keep enough to resume it: the channel key, `spending_pk` and `h`.
Resuming then only needs a rescan of that channel's memos since it was retired.
This ERC does not specify the period.

**Recovery.** A scanner's state is derivable from its channel keys and the announcement log.
A recipient who has lost it SHOULD recover its channel keys from their key sources (Section 2, item 5),
and then process every memo against them in the order they were published, with the window of Section 5.
A recovering scanner MAY use a larger `SCAN_LOOKAHEAD`.

### 7. Recipient

```
stealth_sk = (spending_sk + H(ss_i)) mod n
```

The recipient SHOULD check that `stealth_sk·G` gives the matched address before using the key.

A one-time key and its `ss_i` together give the master spending key:
`spending_sk = (stealth_sk - H(ss_i)) mod n`.
Implementations MUST NOT disclose both for the same payment.
A channel key gives every `ss_i` on its channel,
so implementations MUST NOT disclose a channel key together with any one-time key from that channel.

### 8. Wire format

A memo uses ERC-5564's `announce(schemeId, stealthAddress, ephemeralPubKey, metadata)` unchanged:

| argument | memo |
|---|---|
| `schemeId` | 5 |
| `stealthAddress` | the address of `ss_i` and `spending_pk` (Section 3), 20 B |
| `ephemeralPubKey` | empty |
| `metadata` | `view_tag(ss_i)`, then optional ERC-5564 token metadata |

1. A memo's `ephemeralPubKey` MUST be empty.
2. The view tag MUST be the first byte of `metadata`, as ERC-5564 requires.
3. A sender MAY follow the view tag with the 56 bytes of token metadata ERC-5564 recommends.
   `schemeId` 5 gives no meaning to any byte after the first.
   A scanner MUST read only `metadata[0]`,
   and MUST NOT skip an announcement because `metadata` is longer than one byte.
   These bytes are not bound into any secret,
   so, as under `schemeId` 1, they are the sender's unauthenticated claim.
4. The counter appears in no field, and neither does the channel.

A scanner MUST skip a `schemeId` 5 announcement whose `ephemeralPubKey` is not empty
or whose `metadata` is empty (Section 9).
A scanner MUST process each announcement only under the rules of the `schemeId` it carries.
`schemeId` 5 has no registry entry of its own;
ERC-KKKK and [ERC-BBBB](./eip-BBBB.md) use its [ERC-6538](./eip-6538.md) slot for the options a recipient takes under ERC-8441.

### 9. Errors and skips

| condition | behaviour |
|---|---|
| `schemeId` other than 5 | not processed as a memo |
| `metadata` empty | skip |
| `ephemeralPubKey` not empty | skip |
| view tag mismatch | skip |
| `H(ss_c)` fails its range check (Section 1) | skip |
| announced `stealthAddress` differs from the derived address | skip |
| memo matching no counter in any channel's window | skip |
| a key for a channel the scanner already holds | nothing changes (Section 6) |
| the sender does not know that the recipient scans the channel, or uses `spending_pk` | no memo (Section 2, item 4) |
| the next counter is past item 3's bound | no memo yet: the sender waits, or establishes a new channel (Section 4) |
| a sender's counter would repeat or reach 2^128 - 1 | error, at the sender (Section 4) |

A memo that matches no window can be a memo to someone else,
a memo from a sender that skipped past the window, or a memo on a channel the scanner retired.
A scanner cannot tell these apart, so it skips the memo.

## Rationale

### Why `schemeId` 5 does not specify the key exchange

A memo needs only a shared key and the recipient's spending key.
The payment secret, the counter, the window, replay and recovery do not depend on how the key was produced.
If they are specified once, a key exchange only has to derive one more key to support memos,
and a scanner can accept keys from a new source without a new message format.
Questions such as where a post-quantum ciphertext is carried stay out of the memo format.
Section 2 lists what a key source has to provide,
so that a new key source can be checked against that list.

The same construction is used by Bitcoin Improvement Proposal (BIP) 47 reusable payment codes,
which derive many addresses per sender and recipient from one notification and an index,
and by Aztec's tag hopping and Starknet's channels.

### Why memos start at counter 1

A key that comes with a payment, as ERC-KKKK's does, already has that payment,
under its own scheme's secret.
Giving counter 0 a second secret derived from `k_pairwise` would put two addresses on one payment,
or make the opening's address a function of the channel key, which its scheme does not compute.
Memos therefore start at counter 1, whatever the key source, so the window rules are the same on every channel.

### Why the counter is not on the wire

A counter in each memo would show every observer the position of each payment in its channel,
and the age of a channel from a large counter.
Both sides derive the counter instead.
Hence a scanner has to try a window of counters,
and a sender keeps every memo inside it (Section 4, item 3).
A sender that pays faster than its memos are finalized reaches that bound, and waits or opens a second channel.
`SCAN_LOOKAHEAD` is fixed at 20, as BIP 44 fixes its gap limit at 20,
because implementations have to agree on it.
Each counter in a window costs two SHA-256 calls, one for `ss_c` and one for its view tag,
and a window has at most `2 · SCAN_LOOKAHEAD` counters.

### Why the window extends below the highest matched counter

Memos are announced separately.
A sender that announces from several accounts, or through a relayer, does not control the order in which they are included.
If the window only covered counters above the highest one matched,
a memo included after a later one would be missed.
The window therefore also covers `SCAN_LOOKAHEAD` counters below it,
and the scanner remembers which of those it has matched, so a replayed memo is not reported twice.

### Why the secret is SHA-256 of a separator, the channel key and the counter

After the key is established both parties hold `k_pairwise` and need a PRF over the counter.
SHA-256 under a domain separator, with fixed-length inputs, serves as that PRF.
The secret does not need to bind how the key was established,
since the key source binds that into `k_pairwise` (Section 2, item 3).

### Why a channel runs one way

A refund on the channel that carried the payment would be derived from the same secrets as the payment it refunds,
and a wallet could not tell its own outgoing payments from incoming ones.
The payee's key would also have to come from somewhere:
an ERC-8441 opening tells the recipient nothing about who sent it, and the payer may not be registered anywhere.
A second channel, with its own key and its own payee, gives the reverse direction both,
under whatever key source the two parties use.

### Why ERC-5564's three methods are not defined

ERC-5564's `generateStealthAddress`, `checkStealthAddress` and `computeStealthKey` are stateless,
and a memo can only be checked with a channel key.
A `schemeId` 5 version of them would have nothing to check.

### Why the announced address decides, with a one-byte view tag

A memo carries only the view tag and the announced address, so one of them has to identify the payment.
The address has 20 bytes and is a function of the payment secret, so comparing it is exact.
The view tag can then stay the single byte of ERC-5564,
and ERC-5564's token metadata stays where it is.
A wider tag would let a scanner decide on the tag alone,
but would move the token metadata and add nothing the address comparison does not give.
A scanner thus derives an address only for the counters in a window whose tag matches, about 1 in 256.

### On-chain state

Announcements are event logs and calldata, which are history, not state.
`schemeId` 5 adds no state of its own.
A key source may add some: ERC-KKKK's options entry is one storage slot in the ERC-6538 registry.

### Cost

These are Prague figures:
the `gasUsed` of transactions executed under the Prague hardfork rules.
The ERC-5564 announcer runs its canonical deployed runtime bytecode at its mainnet address,
`0x55649E01B5Df198D18D95b5cc5051630cfD45564`.
The `schemeId` 5 rows use a real memo.
The `schemeId` 1 rows use constructed payloads of the same lengths with no zero byte.

**Announcement**, a standalone `announce()` call:

| schemeId | `ephemeralPubKey` + `metadata` | calldata | gas | pricing rule | vs classical |
|---|---|---|---|---|---|
| 1 (classical) | 34 B | 292 B | 28313 | standard | 1.00x |
| 5 (memo) | 1 B | 228 B | 26961 | standard | 0.95x |
| 5 (memo with token metadata) | 57 B | 260 B | 27793 | standard | 0.98x |

A memo costs less than a classical announcement because its empty `ephemeralPubKey`
is two 32-byte words shorter, in calldata and in the event data.
Both pay the standard calldata rate, so a calldata repricing moves both.

**Payment end to end**, for native ETH only:

| schemeId | announce | fund | spend | total gas |
|---|---|---|---|---|
| 5 (each memo) | 26961 | 21000 | 21000 | 68961 |

Each measured payment announces, funds the derived address, and spends from it with the derived key.
A token payment adds the token transfer.
Unless the sender sponsors gas, it also needs a transaction that funds the stealth EOA,
which links addresses (Security Considerations).
The cost of establishing the key depends on the key source.
Under ERC-KKKK it is an ordinary ERC-8441 payment, once per channel.

## Backwards Compatibility

This ERC needs no consensus change, no new opcode and no new contract.
It calls ERC-5564's `announce()` as deployed.
Existing `schemeId` 1 and `schemeId` 3 deployments are unaffected.
ERC-5564 requires the ERC that standardises a scheme to declare its `schemeId`,
and this ERC declares `schemeId` 5.

`schemeId` 5 departs from ERC-5564's conventions in three ways.
First, it registers no meta-address: a channel's keys come from its key source.
Second, a memo's `ephemeralPubKey` is empty,
so a tool that assumes `schemeId` 1 lengths has to branch on `schemeId` first.
Third, it defines none of ERC-5564's three methods,
since a memo cannot be checked without a channel key.

It keeps ERC-5564's other conventions.
The view tag is the first byte of `metadata`,
which can carry ERC-5564's token metadata after it.

## Test Cases

Conformance vectors for this ERC are in the three files below.
Each row states the requirement it pins, its inputs and the expected output,
and, where a mistake is likely, the wrong output it distinguishes.

| file | rows | what it pins |
|---|---|---|
| [`vectors/section-1.json`](../assets/eip-WWWW/vectors/section-1.json) | 6 | Section 1: the offset, its range check, byte order and the view tag |
| [`vectors/section-2.json`](../assets/eip-WWWW/vectors/section-2.json) | 6 | Sections 4, 5, 7 and 8: memos, their stealth keys and wire shape, and the address as the deciding test |
| [`vectors/section-3.json`](../assets/eip-WWWW/vectors/section-3.json) | 2 | Sections 3 and 5: the payment secret at each counter, and the window |

Section 1's rows are ERC-8441's, with the same values and identifiers, so there is no `V1-06`.
The `V5-` prefix identifies `schemeId` 5 vectors, and ERC-KKKK's `section-4.json` continues the same identifiers.

Two conventions apply to the vectors:

- The range check's failure is tested synthetically.
  No findable `ss` produces a `base` that is 0 or at least `n`,
  so V1-03 and V1-04 supply `base` directly.
- The rows start from a key, not a key exchange.
  Every row takes the channel key of ERC-KKKK's V5-12 and V5-10's `spending_pk`.
  Any 32 bytes would do; using one key lets the rows share it.

```
V5-01  k_pairwise = d8e180fff65cb2c76e9d0c63b542927e53623ed101b479c3d25f5a2e9e171de0
       ss_1       = 2bd6df09e08c918174c6bc74c14efc3f617257a5e86b0a633cb877452b58d3dc
       ss_2       = 7ee5e4993c9427ca2a7977dc503f295c827af2ccce67c7fde2670133546d1758
       ss_(2^64)  = 05c7a61bd215fede00f8a28c6f368fdb773b6d18c2ea7ce514ce868ad203413e

V5-02  spending_pk = 03baf7689c0a3558fb604589036a8d1e4b685d909f6e0e2c6018a14049ae64ec26
       counter 1: announce(5, d8da099cb0113f356e21b639892353e944d5173a, empty, c8)
       counter 2: announce(5, 9965f37a01c871f620f27e55cd17969815d97c2d, empty, 95)
       counter 3: announce(5, f412ef441cd151f2a103618350edb39e76ca2304, empty, 32)

V5-07  SCAN_LOOKAHEAD = 20, a channel just added (h = 0); memos sent at counters 21, 20, 1, 1, 21, 41, 2, 22
       skip, match 20, match 1, skip, match 21, match 41, skip, match 22
```

## Security Considerations

### What this scheme protects, and what it does not

`schemeId` 5 protects the announcement layer:
the link between an announcement and its recipient,
against an adversary who reads every announcement and every registry entry,
for as long as the channel key stays secret.
With ERC-KKKK's key source this holds now and after the adversary builds a cryptographically relevant quantum computer (CRQC).
It does nothing for the rest of the on-chain transaction graph:

- The sender's funding transfer to the stealth address is public,
  as in any stealth-address scheme.
- A recipient who spends from or sweeps several stealth addresses into one account links them,
  to each other and to that account.
- A stealth EOA that receives only tokens needs ETH for gas.
  Whoever funds it is linked to it,
  so ERC-5564's discussion of recipients' transaction costs applies unchanged.
- Timing and amounts can correlate payments.

### A channel is no stronger than its key

Every payment secret on a channel is derived from `k_pairwise`,
so whoever obtains `k_pairwise` can link every memo on the channel and derive its payment secret.
A key source's strength is the channel's (Section 2, item 2).
Breaking one key exchange opens every payment on its channel, past and future,
while breaking one per-payment exchange opens one payment.

### What the event shape reveals

A memo is a `schemeId` 5 announcement with an empty `ephemeralPubKey`,
so an observer can count memos.
Without the channel key,
an observer can neither tell which channel a memo belongs to nor link it to how the key was established,
since the view tag and address of each memo are derived from the channel key.
A key source states what its own messages reveal.

ERC-5564's `Announcement` event records the calling account as an indexed topic.
A sender that announces every payment from one account links its own announcements to each other,
under every scheme.
A sender that wants its payments to one recipient to be unlinkable to each other SHOULD announce from separate accounts or through a relayer.

### No forward secrecy within a channel

`k_pairwise` is fixed for the life of a channel and derives every payment secret on it.
Anyone who obtains a channel key can link every past and future payment on that channel,
and derive their payment secrets.
Under a per-payment scheme the same loss affects one payment.
A sender that wants to limit it SHOULD establish a new channel from time to time,
at the cost of its key source.

### Spending once a CRQC exists

Spending is secp256k1, so a CRQC breaks it the way it breaks every EOA.
A spend reveals the stealth address's public key, from which the private key can then be computed.
A CRQC also recovers `spending_sk` from a published `spending_pk`.
From then on, anyone who holds a channel key can spend every payment on that channel,
and that includes a delegated scanner.
What survives a CRQC is the privacy of announcements already published,
for as long as the key source holds.
Funds need a separate migration before that point.

### Delegating a channel

A channel can be delegated by handing over `(k_pairwise, spending_pk)`,
which lets a watcher find that channel's memos, with their timing and count, and no others.
Before a CRQC it cannot spend them.
Such a watcher can derive every payment secret on the channel,
so Section 7 forbids disclosing any one-time key of that channel to it.
A key source may give a broader delegation, as ERC-KKKK's tracking key does, and states which channels it covers.

### One-time key, payment secret and channel key

A leaked one-time key together with its `ss_i` yields the master spending key,
and so does a leaked one-time key together with its channel key.
A leaked one-time key alone yields nothing.
This follows from ERC-5564's additive derivation.
Section 2, item 3 keeps a key source's own secrets from giving the channel key.

### Sender state

A sender that reuses a counter repeats a stealth address,
which links two payments on-chain and puts both on one key (Section 4).
A sender that loses its counter and guesses too high is missed by scanners until they recover,
and one that guesses too low reuses a counter.
A sender that leaves more than `SCAN_LOOKAHEAD` counters unused, or runs that far ahead of a memo still to be included, is missed in the same way,
which Section 4, item 3 rules out.
The recipient cannot detect either in time to warn the sender.
Hence a sender that may have lost state establishes a new channel.
Before sending memo `i`, it persists `i + 1` as the next unused counter (Section 4, item 2).

### Lost keys

A recipient that never obtains a channel's key, or loses it and cannot recover it, skips every memo on it
as a memo that matches no window.
Section 2, item 5 asks a key source to make the key recoverable,
and Section 6 requires a scanner that obtains a key late to scan the memos it missed.

### Channel flooding and scanner cost

Anyone who can make a recipient accept a channel key can make it scan a channel.
Each channel adds a window of up to `2 · SCAN_LOOKAHEAD` counters to derive,
and one lookup to every memo the scanner processes, for as long as it is kept live.
A scanner cannot tell an attacker's channels from real ones,
nor channels whose sender will pay from channels whose sender never will.
A scanner that derives window addresses in advance (Section 5)
pays for channels in memory, not in time per memo.
Section 6 lets a scanner stop deriving idle channels,
and a scanner SHOULD limit the channels it keeps live with such a policy,
together with the denial-of-service countermeasures discussed in ERC-5564.
To keep a channel live under such a policy, an attacker has to pay for a memo in every period.
Every malformed field is a skip (Section 9),
so malformed input cannot halt a scan.

A match shows that an announcement was addressed to the recipient,
not that anything was paid:
as with `schemeId` 1, a wallet learns what arrived from the stealth address's balances.

### View tag

The view tag is one byte of a digest of a payment secret,
separate from the digest that yields the offset.
It tells an observer without the payment secret nothing,
and unlike `schemeId` 1 it does not shorten the offset digest.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
