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
Both parties walk a hash chain from the key, one step per memo,
and derive each memo's payment secret from its chain key,
with no public-key operation and nothing on the wire that names the counter.
Each party keeps only the chain key of the lowest counter it still needs,
so its channel state gives none of the memos below it,
and a scanner can hand a channel over from a chosen counter on.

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
The sender and the recipient each have to keep a chain key and a counter per channel.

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
and a hash chain over a counter gives each later payment a fresh secret.
Its announcement then carries only the one-byte view tag.

A shared key also lets each party limit what its state gives away.
Both parties step the chain forward and erase the keys behind them,
so a stolen device, a backup or a delegated scanner holding a channel's state from some counter on
can find the memos from that counter on and none before it.
A recipient can therefore delegate one channel from a chosen counter,
without the memos it received before.

The way the key is established can change without changing the payments,
for example to a cheaper or stronger key exchange, or to a new way of carrying a ciphertext.
This ERC therefore specifies only what a payment on a channel is and how both parties keep the channel,
and leaves the key exchange to other specifications.

On the other hand, both parties have to keep state,
a chain key that leaks gives every later memo on its channel until a new channel replaces it,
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
Both parties start from

- `k_pairwise`, the 32-byte channel key, and
- `spending_pk`, the recipient's secp256k1 spending public key, whose secret key `spending_sk` only the recipient holds.

Neither party keeps `k_pairwise` once the channel is set up:
each keeps a chain key in its place (Section 3),
the sender with a counter (Section 4) and the recipient's scanner with a window (Section 5).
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

### 3. The chain and payment secrets

Both parties derive one chain key per counter from `k_pairwise`:

```
c_0  = k_pairwise
c_i  = SHA256("pq-stealth/pairwise-chain/v1" || c_(i-1) || u128be(i))          32 B
```

The memo at counter `i ≥ 1` uses the payment secret

```
ss_i = SHA256("pq-stealth/pairwise-payment/v1" || c_i || u128be(i))            32 B
```

and derives its stealth key pair and address from `ss_i` and `spending_pk`, as in Section 1.
A chain key `c_j` gives every chain key and payment secret at counters `j` and above,
and none below `j`, since each step is a one-way function of the key before it.
A party that holds `c_j` and has erased every earlier chain key, `k_pairwise` included,
holds nothing that gives a memo below `j`.
Sections 4 to 6 state which chain key each party keeps.

Counter 0 is never a memo:
a key source whose key comes with a payment, such as ERC-KKKK's opening, already has that payment,
and leaving counter 0 out keeps it from having a second secret derived from `k_pairwise`.
Spending uses secp256k1 ECDSA from an ordinary EOA,
so it needs no new verifier and no consensus change.

```
memo, counter i = 1, 2, ...:
  sender    : announce(5, address(ss_i), empty, view_tag(ss_i)); pay the address;
              keep c_(i+1) in place of c_i                                             (Section 4)
  scanner   : for each channel, compare the view tag, then the address,
              of ss_c for each counter c in the channel's window;
              keep the chain key of the window's lowest counter                        (Section 5)
  recipient : stealth_sk = (spending_sk + H(ss_i)) mod n                               (Section 7)
```

### 4. Sender

The sender keeps, for each channel, `spending_pk`, the next unused counter `i`, starting at 1,
and its chain key `c_i`.
For each memo it takes the next unused counter `i`, derives `ss_i` from `c_i` (Section 3),
replaces `c_i` with `c_(i+1)`, derives `address` from `ss_i` and `spending_pk` (Section 1),
calls ERC-5564 `announce(5, address, ephemeralPubKey, view_tag(ss_i))` with an empty `ephemeralPubKey`,
and pays `address`.
The `stealthAddress` argument MUST be `address`, because scanners compare against it.
The sender MAY append ERC-5564's token metadata after the view tag.

1. A sender MUST use each counter at most once, in increasing order.
   A repeated counter repeats the stealth address,
   which links the two payments on-chain and puts both on one key.
2. A sender MUST persist the next unused counter, with its chain key, before it sends the memo that uses it,
   so that a crash cannot lead it to reuse a counter.
   A counter persisted but never sent leaves a gap, which the scanner's window absorbs within item 3's bound (Section 5).
3. A sender MUST NOT send the memo at counter `i` unless `i ≤ f + SCAN_LOOKAHEAD`,
   where `f` is the highest counter whose memo is in a finalized block, 0 if none is,
   and `i < p + SCAN_LOOKAHEAD` for every counter `p` whose memo it sent and that may still be included.
   Otherwise a scanner can miss memo `i` if the memos above `f` never land,
   or miss memo `p` if `i` lands first.
   A sender at this bound waits for its memos to be finalized, or establishes a new channel.
   A memo carries neither its channel nor its counter, and the sender's chain key derives no memo below its next counter,
   so the sender keeps each memo's counter and `stealthAddress` until the memo is in a finalized block,
   and finds `f` and every `p` from those and the log.
   A memo the sender cannot show will never be included counts as one that may still be.
4. If `H(ss_i)` fails (Section 1), the sender skips counter `i` and uses `i + 1`.
5. A counter MUST be less than 2^128 - 1, so that the next counter still fits in 16 bytes.
6. A sender MUST NOT keep `k_pairwise`, or a chain key below its next unused counter,
   once it holds the chain key of that counter.
   A key kept below it gives every memo the sender has sent above that key (Security Considerations).

A sender MAY keep more than one channel to the same recipient.
A sender that loses a channel's state, or the memos it keeps for item 3, or may have,
MUST NOT guess its counter, and SHOULD establish a new channel.
A sender SHOULD also establish a new channel after a long period without memos,
since a scanner MAY stop scanning an idle channel (Section 6).

### 5. Scanner

A scanner processes each announcement under `schemeId` 5 whose `ephemeralPubKey` is empty
and whose `metadata` is non-empty (Section 8).
It keeps, for each channel it receives on,
`h`, the highest counter it has matched,
which counters in `(h - SCAN_LOOKAHEAD, h]` it has matched,
and the chain key of the window's lowest counter, or of `h + 1` if the window is empty.
A channel starts with `h = 0`, counter 0 matched, and `c_1`.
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
sets `h` to `c` if `c` is greater,
and steps its chain key up to the window's new lowest counter.
The lowest counter never moves down:
a counter leaves the window from below only when it is matched or falls out of the band below `h`.
A scanner MUST NOT keep `k_pairwise`, or a chain key below its window's lowest counter,
once it holds the chain key of that counter.
A scanner MUST NOT report a memo that matches no channel.
A scanner MUST try every counter in the window of every channel it keeps live,
and MAY try more with a larger `SCAN_LOOKAHEAD`.
The counters above `h` absorb gaps the sender left (Section 4),
and those below `h` find memos included out of order.

The address comparison decides a match.
The one-byte view tag only lets a scanner skip the offset,
the point arithmetic and the address hash for 255 of 256 candidates.
The view tag depends only on the chain and the counter,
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
It derives `c_1` and the channel's identifier

```
channel_id = SHA256("pq-stealth/pairwise-id/v1" || k_pairwise)                 32 B
```

keeps both, and erases `k_pairwise`.
The identifier gives no chain key and no payment secret,
and lets the scanner recognise the key if it is given again.
A scanner MUST NOT add a channel it already holds, live or retired:
a key whose `channel_id` it holds, given again, changes nothing,
and MUST NOT reset the channel's `h`, matched counters or chain key.

**Late keys.** A scanner can obtain a key after memos on it were published,
for example from an ERC-KKKK opening whose ciphertext was delivered again (ERC-KKKK Section 6), from a backup, or by handover.
A scanner that adds a channel MUST then scan the memos published since the earliest point a memo on it could have been,
which the key source states (for ERC-KKKK, the opening's block),
in the order they were published, with the window of Section 5.
It MUST do so before it matches any later memo on the channel:
the chain only moves forward, so a window that has moved past a missed memo cannot go back for it.

**Roles.** The channel key is symmetric,
so a sender's own memos match the sender's own derivation.
A wallet that both sends and receives MUST keep the channels it sends on
apart from the channels it scans,
and MUST NOT match memos against a channel it sends on.
Otherwise it reports a memo it sent as a memo it received.
Persisted channel state SHOULD record which of the two roles it belongs to,
and an implementation MUST NOT restore it into the other role.

**Handing a channel over.** A scanner MAY hand a channel to another scanner from a counter `j`
at or above its window's lowest counter, by giving it `(channel_id, j, c_j, spending_pk)`.
The receiving scanner adds the channel with `h = j - 1`, every counter below `j` matched, and `c_j`,
and from then on keeps it as any other channel.
It finds the channel's memos at `j` and above, and none below.
The tuple carries no window above `j`,
so the handing scanner also gives a block at or before the first memo at `j` or above, e.g., the opening's block,
and the receiving scanner adds the channel as a late key from that block.
A scanner moving to a new device hands its channels over from their lowest counters,
and a recipient delegating one channel hands it over from the counter where the delegation starts.
A channel handed over cannot be taken back:
`c_j` gives every later memo on the channel (Security Considerations).

**Idle channels.** A scanner MAY retire a channel that has had no memo for a period of its choosing,
and stop deriving its window.
It MUST keep the channel's `channel_id`, so that the key given again, e.g., by a replayed opening, does not add the channel anew,
and MUST NOT present the channel to its user as live.
It SHOULD keep enough to resume the channel: `spending_pk`, the window and its chain key.
Resuming then needs a scan of the channel's memos since it was retired, as for a late key.
A sender may still send on a retired channel,
so a scanner SHOULD resume each from time to time.
This ERC does not specify either period.

**Recovery.** A scanner's state is derivable from its channel keys and the announcement log.
A recipient who has lost it SHOULD recover its channel keys from their key sources (Section 2, item 5),
add each channel as in this section, from `c_1`,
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
A channel key gives every `ss_i` on its channel, and a chain key `c_j` every `ss_i` with `i ≥ j`,
so implementations MUST NOT disclose a channel key or chain key together with a one-time key whose `ss_i` it gives.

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
The chain, the payment secret, the counter, the window, replay and recovery do not depend on how the key was produced.
If they are specified once, a key exchange only has to derive one more key to support memos,
and a scanner can accept keys from a new source without a new message format.
Questions such as where a post-quantum ciphertext is carried stay out of the memo format.
Section 2 lists what a key source has to provide,
so that a new key source can be checked against that list.

Bitcoin Improvement Proposal (BIP) 47 reusable payment codes also derive many addresses per sender and recipient
from one notification and an index,
and so do Aztec's tag hopping and Starknet's channels.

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
Each counter in a window costs three SHA-256 calls, one chain step, one for `ss_c` and one for its view tag,
and a window has at most `2 · SCAN_LOOKAHEAD` counters.

### Why the window extends below the highest matched counter

Memos are announced separately.
A sender that announces from several accounts, or through a relayer, does not control the order in which they are included.
If the window only covered counters above the highest one matched,
a memo included after a later one would be missed.
The window therefore also covers `SCAN_LOOKAHEAD` counters below it,
and the scanner remembers which of those it has matched, so a replayed memo is not reported twice.

### Why a hash chain

After the key is established both parties need a fresh secret per counter.
A pseudorandom function (PRF) keyed with `k_pairwise` and applied to the counter would give one,
but both parties would then keep `k_pairwise` for the life of the channel,
and whoever later obtained either party's state, a backup of it, or a delegated scanner's copy
could link every memo the channel had carried.
A hash chain gives the secrets from state that only moves forward:
each party keeps the chain key of the lowest counter it still needs, and that key gives nothing below it.
A scanner can then hand a channel over from any counter it still holds,
and the receiver gets the memos from there on and no earlier one.

The chain steps once per counter.
A chain that stepped once per epoch of `E` counters would save a hash per counter,
and would leave up to `E - 1` memos below a party's counter derivable from its state,
with `E` one more parameter both sides have to agree on.
The payment secret hashes `c_i` under its own domain separator rather than using `c_i`,
so that no value that derives a memo's address also derives the next chain key.
Each step binds its counter, as the payment secret does,
so a step cannot be applied at the wrong position.
The chain and the secret do not need to bind how the key was established,
since the key source binds that into `k_pairwise` (Section 2, item 3).

This is the symmetric-key ratchet of the Signal protocol's message keys,
without its Diffie-Hellman steps:
a channel carries no message from the recipient back to the sender that could carry them.
Hence a channel has forward secrecy for its state, and no protection after a compromise (Security Considerations).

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

**Receiver scanning.** The accompanying benchmark compares fresh ERC-8441 payments
with Section 5's per-channel tag lookup and global address lookup.
Its synthetic workload contains 64 matching payments and 64 unrelated announcements,
half ERC-8441 openings and half memos.
The channel scanners start with 128 established channels; 64 receive one memo each and 64 receive none.
Fresh payments perform 96 decapsulations; the channel scanners perform 32, for the unrelated openings.
Channel establishment and confirmation are excluded.

The CPU figures below are medians of three trials on one Intel Xeon E5-2696 v4 core,
using rustc 1.94.1 in release mode. Heap is measured separately and excludes recipient keys and fixtures.
`harness/channel-reuse/measured.json` records the measurements and source hashes.

| Scanner | Setup (ms) | Scan (ms) | Live scanner heap (B) |
|---|---:|---:|---:|
| Fresh ERC-8441 payments | <0.001 | 33.889 | 0 |
| Per-channel tag lookup | 5.943 | 108.217 | 358048 |
| Global address lookup | 329.858 | 17.346 | 1127872 |

In this workload, the tag scanner takes longer despite fewer decapsulations because it checks each live channel for an unrelated memo.
Precomputing addresses reduces scan time, but increases setup time and heap use.
Both channel scanners serialize to 15488 bytes; their lookup caches are outside that record.
The smaller memo therefore removes repeated decapsulation without removing the cost of keeping channels live.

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
| [`vectors/section-3.json`](../assets/eip-WWWW/vectors/section-3.json) | 3 | Sections 3, 5 and 6: the chain and the payment secret at each counter, the window, and a channel handed over |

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
       c_1        = 3ea54586e6246d72aa1f076a9a95487fcb5bed9e22cf8394dd96d4bcd1aeb49e
       c_2        = 5a66a840f7e0e9d146fa0b9f027def90a49d96011fb320c31c20489571c5a79f
       ss_1       = 9c890fe7206ac60c0dc143a093f27bf8dcb1b449de12c100ef1d6790980d6dc7
       ss_2       = 5b626066d0a05ece67b8629d097785635b47e675d48669a80f4015d4a531c2da
       given c_(2^64) = 5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c:
       ss_(2^64)  = c2c7dee08c566ac804afba3a1182383bfe26937d72361a36fbe94c98e3823eca

V5-02  spending_pk = 03baf7689c0a3558fb604589036a8d1e4b685d909f6e0e2c6018a14049ae64ec26
       counter 1: announce(5, 53e6ce27ee64c9b1083ba1f6d0ac0004b938e489, empty, 04)
       counter 2: announce(5, a784c055a57055856225feddbdca759348136d7f, empty, 41)
       counter 3: announce(5, e8ca99b33522c9be51241091cd92769f27a2dbfa, empty, 8a)

V5-07  SCAN_LOOKAHEAD = 20, a channel just added (h = 0); memos sent at counters 21, 20, 1, 1, 21, 41, 2, 22
       skip, match 20, match 1, skip, match 21, match 41, skip, match 22

V5-07a the same channel handed over at counter 5, c_5 = 762ef33e35f1e1dbbb50829f445d846b01e4c7038927c7c2eeb7f1162045f765;
       memos sent at counters 4, 5, 3, 7, 6, 1
       skip, match 5, skip, match 7, match 6, skip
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
The chain of Section 3 limits what a party's state gives, and leaves what `k_pairwise` gives unchanged.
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

### Forward secrecy of channel state

A party's state holds one chain key per channel, at the lowest counter it still needs (Sections 4 to 6).
Whoever obtains that state, e.g., from a stolen device, a backup or a scanner a channel was handed to,
can link the channel's memos from that counter on and derive their payment secrets,
and learns nothing about the memos below it.
An implementation that keeps `k_pairwise` or an earlier chain key loses this for every memo above that key,
which Sections 4 and 5 forbid.
A sender's record of its memos not yet finalized (Section 4, item 3) links those memos to the channel
until the sender drops them.

This holds against the loss of channel state alone.
Whoever can recompute `k_pairwise` from its key source walks the chain from `c_0`
and finds every memo on the channel, past and future,
as a recovering recipient does (Section 6).
A key source states which secrets give `k_pairwise` (Section 2, item 2),
and a party that keeps those secrets beside its channel state gets no forward secrecy from the chain.

The chain gives no protection after a compromise.
Both parties step the same chain with no fresh input,
so a leaked chain key keeps giving every later memo on its channel.
Only a new channel, from a new key, ends that exposure.
A sender that wants to bound it SHOULD establish a new channel from time to time,
at the cost of its key source.

### Spending once a CRQC exists

Spending is secp256k1, so a CRQC breaks it the way it breaks every EOA.
A spend reveals the stealth address's public key, from which the private key can then be computed.
A CRQC also recovers `spending_sk` from a published `spending_pk`.
From then on, anyone who holds a channel key or chain key can spend every payment it gives,
and that includes a delegated scanner.
What survives a CRQC is the privacy of announcements already published,
for as long as the key source holds.
Funds need a separate migration before that point.

### Delegating a channel

A channel can be delegated by handing it over from a counter `j` (Section 6),
which lets a watcher find that channel's memos from `j` on, with their timing and count,
and no memo below `j` or on another channel.
Before a CRQC it cannot spend them.
Such a watcher can derive the payment secret of every memo from `j` on,
so Section 7 forbids disclosing to it any one-time key from that range.

A delegation cannot be ended within the channel, since `c_j` gives every later memo on it.
It ends when the channel does:
when the sender stops sending on it, e.g., because the recipient's key source has moved it to a new channel.
A key source may give a broader delegation, as ERC-KKKK's tracking key does,
and states which channels it covers and how the delegation ends.

### One-time key, payment secret and channel key

A leaked one-time key together with its `ss_i` yields the master spending key,
and so does a leaked one-time key together with its channel key, or with any chain key at or below its counter.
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
Hence a sender that may have lost state establishes a new channel,
and persists the counter and its chain key before each memo.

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
