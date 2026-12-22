//! schemeId 5: stealth payments on a pairwise channel, specified by
//! `spec/ERC-WWWW-schemeid5.md`. A bare section number in this module is that document's.
//!
//! A channel starts from a 32-byte key `k_pairwise` that a sender and a recipient share, and the
//! recipient's secp256k1 spending point. How the two came to share the key is not this
//! module's concern (§2): [`SenderChannel::new`] and [`ScannerChannels::open`] take it from
//! whatever established it, and [`crate::scheme3`] is one way, from an ERC-8441 payment.
//! Neither keeps it: each walks the channel's hash chain from it (§3) and keeps only the chain
//! key of the lowest counter it still needs, so its state gives no earlier payment.
//!
//! Each counter's secret is an ERC-5564 stealth payment: §1 gives its offset, view tag and
//! address, §3 its secret, §7 its spend key, and §8 its one-byte memo. The match test is the view
//! tag, then the address, and the address decides (§5). The chain, the counters, the window and
//! their persistence are [`crate::pairwise`]'s.

use std::collections::BTreeMap;

use pqsa_core::{Bytes32, Error, VIEW_TAG_BYTES};
use pqsa_ec::CompressedPoint;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::pairwise::{
    COUNTER_BYTES, Chain, Counter, FIRST_COUNTER, ROLE_SCANNER, ROLE_SENDER, SCAN_LOOKAHEAD,
    SCAN_LOOKAHEAD_MAX, WINDOW_HEADER_BYTES, Window, channel_id,
};

/// The ERC-5564 `schemeId` memos are announced under. Not reserved with the ERC-5564 authors.
pub const SCHEME_ID: u64 = 5;

/// Human-readable name, for vectors, test output and the deterministic seed stream. Never
/// parsed, but changing it changes the seeds [`pqsa_core::SenderState`] draws.
pub const NAME: &str = "schemeId 5 (pairwise channel)";

/// Offset domain separator. §1.
pub(crate) const DS_OFFSET: &[u8] = b"pq-stealth/offset/v1";
/// View-tag domain separator. §1.
const DS_VIEWTAG: &[u8] = b"pq-stealth/view-tag/v1";
/// The payment-secret domain separator (§3): `ss_i = SHA256(DS_payment ‖ c_i ‖ u128be(i))`.
pub const DS_PAYMENT: &[u8] = b"pq-stealth/pairwise-payment/v1";

/// Bytes every channel record starts with: `role(1) ‖ channel_id(32) ‖ chain_key(32) ‖
/// spending(33)`. The core's state follows: a [`Counter`] in a [`SenderChannel`] record, a
/// [`Window`] in a [`ScannerChannel`] record, and the chain key is that of the counter the state
/// names (§4, §5).
const RECORD_PREFIX_BYTES: usize = 1 + 32 + 32 + 33;
/// Bytes of a [`SenderChannel`] record.
const SENDER_RECORD_BYTES: usize = RECORD_PREFIX_BYTES + COUNTER_BYTES;

/// One-time spending key with redacted `Debug` and cleanup on drop.
pub type SpendKey = SecretBox<Bytes32>;

/// Borrow a [`SpendKey`]'s 32 bytes for a secp256k1 ECDSA signer. Keep the owner alive.
#[must_use]
pub fn spend_key_bytes(k: &SpendKey) -> &[u8] {
    k.expose_secret()
}

/// The recipient's spending secret, whose point the channel pays (§2, §7). Never delegated.
#[derive(Clone)]
pub struct Master {
    /// Scalar every one-time key is offset from.
    pub spending_seed: Zeroizing<Bytes32>,
}

// ------------------------------------------------------------------------------------------
// §1: offset and view tag. §3: payment secret.
// ------------------------------------------------------------------------------------------

/// `SHA256(DS_viewtag ‖ ss)[0]`. Does not compute the offset. §1.
#[must_use]
pub fn view_tag_of(ss: &Bytes32) -> [u8; VIEW_TAG_BYTES] {
    let mut h = Sha256::new();
    h.update(DS_VIEWTAG);
    h.update(ss);
    let digest = Zeroizing::new(h.finalize());
    let mut tag = [0u8; VIEW_TAG_BYTES];
    tag.copy_from_slice(&digest[..VIEW_TAG_BYTES]);
    tag
}

/// `H(ss)`: `SHA256(DS_offset ‖ ss)` read big-endian, if `0 < base < n`. §1.
///
/// # Errors
///
/// [`Error::NoValidScalar`] if `base` is 0 or at least `n` (probability about 2⁻¹²⁸). Nothing
/// is reduced mod `n` and nothing is retried.
pub fn offset_of(ss: &Bytes32) -> Result<Zeroizing<Bytes32>, Error> {
    let mut h = Sha256::new();
    h.update(DS_OFFSET);
    h.update(ss);
    let digest = Zeroizing::new(h.finalize());
    let mut base = Zeroizing::new([0u8; 32]);
    base.copy_from_slice(&digest);
    pqsa_ec::validate_scalar(&base)?;
    Ok(base)
}

/// `ss_i = SHA256("pq-stealth/pairwise-payment/v1" ‖ c_i ‖ u128be(i))`, with `c_i` the chain key
/// at counter `i` walked from `k_pairwise` (§3).
///
/// Memos use counters 1 and up. The counter is derived on both sides and never published. This
/// walks `i` steps from the channel key, for a party that holds it, e.g. a recovering scanner;
/// [`SenderChannel`] and [`ScannerChannel`] hold the chain instead.
#[must_use]
pub fn payment_secret(k_pairwise: &Bytes32, counter: u128) -> Zeroizing<Bytes32> {
    Chain::from_key(k_pairwise, counter)
        .secret_at(DS_PAYMENT, counter)
        .expect("the chain is at the counter")
}

/// `spending_pk + H(ss)·G` and its address. §1.
pub(crate) fn stealth_address_of(
    spending: &CompressedPoint,
    ss: &Bytes32,
) -> Result<[u8; 20], Error> {
    let offset = offset_of(ss)?;
    let offset_point = pqsa_ec::public_point(&offset)?;
    let stealth = pqsa_ec::add_points(spending, &offset_point)?;
    Ok(pqsa_ec::address_of(&stealth))
}

/// The view tag and address of the memo at `counter` on a channel paying `spending`. §3.
///
/// # Errors
///
/// [`Error::NoValidScalar`] if `H(ss_counter)` fails its range check.
pub fn payment_at(
    k_pairwise: &Bytes32,
    counter: u128,
    spending: &CompressedPoint,
) -> Result<([u8; VIEW_TAG_BYTES], [u8; 20]), Error> {
    memo_of(&payment_secret(k_pairwise, counter), spending)
}

fn memo_of(
    ss: &Bytes32,
    spending: &CompressedPoint,
) -> Result<([u8; VIEW_TAG_BYTES], [u8; 20]), Error> {
    Ok((view_tag_of(ss), stealth_address_of(spending, ss)?))
}

// ------------------------------------------------------------------------------------------
// Wire format, §8
// ------------------------------------------------------------------------------------------

/// A payment on a channel: the view tag and the address, nothing else. §8.
///
/// No field carries the counter: both sides derive it, and a scanner finds it by trying the
/// counters of its window (§5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Memo {
    /// `metadata[0]`: the view tag of this payment.
    pub view_tag: [u8; VIEW_TAG_BYTES],
    /// ERC-5564 `stealthAddress`: the address this payment derives.
    pub stealth_address: [u8; 20],
}

impl Memo {
    /// `(stealthAddress, ephemeralPubKey, metadata)` for `announce(5, …)`: an empty
    /// `ephemeralPubKey` and the view tag alone. ERC-5564's token metadata, if any, is the
    /// caller's to append. §8.
    #[must_use]
    pub fn to_bytes(&self) -> ([u8; 20], Vec<u8>, Vec<u8>) {
        (self.stealth_address, Vec::new(), self.view_tag.to_vec())
    }

    /// Parse ERC-5564 event fields. [`None`] for every shape §9 makes a skip: `metadata`
    /// empty, or `ephemeralPubKey` not empty. Bytes after `metadata[0]` are ignored.
    #[must_use]
    pub fn from_bytes(
        stealth_address: &[u8; 20],
        ephemeral_pub_key: &[u8],
        metadata: &[u8],
    ) -> Option<Self> {
        if !ephemeral_pub_key.is_empty() {
            return None;
        }
        Some(Self {
            view_tag: metadata.get(..VIEW_TAG_BYTES)?.try_into().ok()?,
            stealth_address: *stealth_address,
        })
    }

    /// [`Self::from_bytes`], after checking the event's `schemeId`. Any other `schemeId` is
    /// [`None`]: it is not processed under this scheme's rules (§9).
    #[must_use]
    pub fn from_event(
        scheme_id: u64,
        stealth_address: &[u8; 20],
        ephemeral_pub_key: &[u8],
        metadata: &[u8],
    ) -> Option<Self> {
        if scheme_id != SCHEME_ID {
            return None;
        }
        Self::from_bytes(stealth_address, ephemeral_pub_key, metadata)
    }
}

// ------------------------------------------------------------------------------------------
// Sender, §4
// ------------------------------------------------------------------------------------------

/// A channel as its SENDER holds it. Cannot be scanned with. §6.
///
/// It holds the chain key of its next counter and nothing below it (§4), so a sender's record
/// gives none of the memos it already sent. Not `Clone`: two copies of one counter would use each
/// counter twice (§4).
pub struct SenderChannel {
    /// The channel's identifier (§6), which gives none of its secrets.
    id: Bytes32,
    /// The chain at the next counter.
    pub(crate) chain: Chain,
    /// The recipient's spending point, which every memo pays.
    spending: CompressedPoint,
    /// The next counter. Persist it, with its chain key, before announcing (§4).
    counter: Counter,
}

impl SenderChannel {
    /// A channel just established (§2): the channel key, the recipient's spending point, and
    /// next counter [`FIRST_COUNTER`]. The channel keeps the chain key of counter 1 and drops
    /// `k_pairwise`.
    ///
    /// Call it once per channel key. Calling it again for the same key restarts the counter
    /// and repeats every address on the channel (§4); restore a channel with
    /// [`Self::from_bytes`] instead.
    #[must_use]
    pub fn new(k_pairwise: Zeroizing<Bytes32>, spending: CompressedPoint) -> Self {
        Self {
            id: channel_id(&k_pairwise),
            chain: Chain::from_key(&k_pairwise, FIRST_COUNTER),
            spending,
            counter: Counter::new(),
        }
    }

    /// The channel's identifier, `SHA256("pq-stealth/pairwise-id/v1" ‖ k_pairwise)` (§6).
    #[must_use]
    pub fn id(&self) -> &Bytes32 {
        &self.id
    }

    /// Derive the next memo and consume its counter, if a scanner's window is sure to find it.
    /// §4.
    ///
    /// `included` is the highest counter on the channel whose memo is in a finalized block, 0
    /// if none, and `unconfirmed` the lowest counter whose memo was sent and may still be
    /// included, if any. A memo carries neither its channel nor its counter, and this record
    /// derives no memo below its counter, so the sender keeps each memo's counter and address
    /// until the memo is finalized, and finds both values from those and the log (§4, item 2).
    /// The memo at counter
    /// `i` is derived only if `i ≤ included + L` and `i < unconfirmed + L`, with `L` =
    /// [`SCAN_LOOKAHEAD`], as §4, item 3 requires. Otherwise the result is [`None`], and the
    /// counter stays unused: the sender waits for a memo to be finalized, or opens a new
    /// channel.
    ///
    /// A counter whose offset fails §1's range check is skipped, as §4 requires, and the
    /// next one is used.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `included` or `unconfirmed` is not below the next counter, or
    /// `unconfirmed` is 0. [`Error::CounterExhausted`] if the counter would reach 2¹²⁸ − 1.
    pub fn pay(
        &mut self,
        included: u128,
        unconfirmed: Option<u128>,
    ) -> Result<Option<Memo>, Error> {
        let next = self.counter.next();
        if included >= next || unconfirmed.is_some_and(|p| p == 0 || p >= next) {
            return Err(Error::Malformed);
        }
        let lookahead = SCAN_LOOKAHEAD as u128;
        let top = unconfirmed.map_or(u128::MAX, |p| p.saturating_add(lookahead - 1));
        let top = top.min(included.saturating_add(lookahead));
        loop {
            if self.counter.next() > top {
                return Ok(None);
            }
            let counter = self.counter.take()?;
            let ss = counter_secret_here(&self.chain, counter);
            // `take` refuses 2¹²⁸ − 1, so `counter + 1` fits. The key of `counter` is gone.
            self.chain.advance(counter + 1);
            match memo_of(&ss, &self.spending) {
                Ok((view_tag, stealth_address)) => {
                    return Ok(Some(Memo {
                        view_tag,
                        stealth_address,
                    }));
                }
                Err(Error::NoValidScalar) => continue,
                Err(other) => return Err(other),
            }
        }
    }

    /// The next unused counter.
    #[must_use]
    pub fn next_counter(&self) -> u128 {
        self.counter.next()
    }

    /// Persisted form, role tag first. 114 bytes: `0x01 ‖ channel_id(32) ‖ c_next(32) ‖
    /// spending(33) ‖ next(16, big-endian)`, where `c_next` is the chain key of counter `next`.
    /// Secret.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            [
                &[ROLE_SENDER][..],
                &self.id,
                self.chain.key(),
                self.spending.as_bytes(),
                &self.counter.to_bytes(),
            ]
            .concat(),
        )
    }

    /// Restore from [`Self::to_bytes`]. A scanner record fails at its first byte (§6).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] on a wrong role or length, an invalid point, or `next = 0`: counter
    /// 0 is never a memo (§3).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != SENDER_RECORD_BYTES || bytes[0] != ROLE_SENDER {
            return Err(Error::Malformed);
        }
        let (id, key) = record_keys(bytes)?;
        let spending = pqsa_ec::decode_point(&bytes[65..RECORD_PREFIX_BYTES])?;
        let counter = Counter::from_bytes(&bytes[RECORD_PREFIX_BYTES..])?;
        Ok(Self {
            id,
            chain: Chain::resume(counter.next(), key),
            spending,
            counter,
        })
    }
}

/// `ss` at `counter` from a chain held at that counter.
fn counter_secret_here(chain: &Chain, counter: u128) -> Zeroizing<Bytes32> {
    chain
        .secret_at(DS_PAYMENT, counter)
        .expect("the chain is held at or below the counter")
}

/// A record's channel identifier and chain key, bytes 1 to 65.
fn record_keys(bytes: &[u8]) -> Result<(Bytes32, Zeroizing<Bytes32>), Error> {
    let id: Bytes32 = bytes
        .get(1..33)
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::Malformed)?;
    let key: Bytes32 = bytes
        .get(33..65)
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::Malformed)?;
    Ok((id, Zeroizing::new(key)))
}

// ------------------------------------------------------------------------------------------
// Scanner, §5, and channel state, §6
// ------------------------------------------------------------------------------------------

/// A matched payment: which channel, which counter, what address, under what secret.
#[derive(Clone)]
pub struct Match {
    /// The derived stealth address, equal to the announced one: the comparison decides (§5).
    pub stealth_address: [u8; 20],
    /// The payment secret, for the one-time key: `ss_i` for a memo, or the secret of the
    /// payment that established the channel, when that payment reports it.
    pub shared_secret: Zeroizing<Bytes32>,
    /// Which payment: memos are 1 or more. 0 is a payment that established the channel, as
    /// [`crate::scheme3::admit`] reports one.
    pub counter: u128,
    /// The channel the payment is on, by its identifier (§6).
    pub channel_id: Bytes32,
    /// `k_pairwise`, for a payment that established the channel (counter 0), so the scanner can
    /// open it; drop it once the channel is open. [`None`] for a memo: an open channel keeps no
    /// channel key.
    pub channel_key: Option<Zeroizing<Bytes32>>,
}

/// A channel handed to another scanner from counter `from` on (§6): what that scanner needs to
/// find the channel's memos at `from` and above, and no chain key below it.
#[derive(Clone)]
pub struct Handover {
    /// The channel's identifier.
    pub channel_id: Bytes32,
    /// The first counter handed over.
    pub from: u128,
    /// The chain key at `from`. Secret: it derives every payment from `from` on.
    pub chain_key: Zeroizing<Bytes32>,
    /// The recipient's spending point, which every memo pays.
    pub spending: CompressedPoint,
}

/// A channel as its SCANNER holds it. Cannot be paid from. §5, §6.
///
/// The core's [`Window`] says which counters to try; this scheme tries them by view tag, then
/// by address. The chain is held at the window's lowest counter (§5), and moves up with it.
#[derive(Clone)]
pub struct ScannerChannel {
    id: Bytes32,
    chain: Chain,
    /// The scanner's own spending point.
    spending: CompressedPoint,
    window: Window,
    /// Expected view tag → candidate counters, rebuilt when the window moves. Three hashes per
    /// counter: the chain step, `ss_c` and the tag. The address is derived only on a tag hit.
    tags: BTreeMap<u8, Vec<u128>>,
}

impl ScannerChannel {
    /// A channel whose chain key at `window.lowest()` is `key`.
    fn new(
        id: Bytes32,
        key: Zeroizing<Bytes32>,
        spending: CompressedPoint,
        window: Window,
    ) -> Self {
        let mut ch = Self {
            id,
            chain: Chain::resume(window.lowest(), key),
            spending,
            window,
            tags: BTreeMap::new(),
        };
        ch.reindex();
        ch
    }

    fn reindex(&mut self) {
        let mut tags: BTreeMap<u8, Vec<u128>> = BTreeMap::new();
        for (c, ss) in self.chain.secrets(DS_PAYMENT, self.window.candidates()) {
            tags.entry(view_tag_of(&ss)[0]).or_default().push(c);
        }
        self.tags = tags;
    }

    /// The match this memo would be on this channel, without changing anything.
    fn probe(&self, memo: &Memo) -> Option<Match> {
        for &counter in self.tags.get(&memo.view_tag[0])? {
            let ss = counter_secret_here(&self.chain, counter);
            let Ok(address) = stealth_address_of(&self.spending, &ss) else {
                continue;
            };
            if address == memo.stealth_address {
                return Some(Match {
                    stealth_address: address,
                    shared_secret: ss,
                    counter,
                    channel_id: self.id,
                    channel_key: None,
                });
            }
        }
        None
    }

    fn commit(&mut self, counter: u128) {
        self.window.commit(counter);
        // The lowest counter never moves down, so this erases exactly the keys left behind.
        self.chain.advance(self.window.lowest());
        self.reindex();
    }

    /// Match a memo against this channel. A hit records the counter and moves the window; a
    /// miss changes nothing.
    pub fn match_memo(&mut self, memo: &Memo) -> Option<Match> {
        let m = self.probe(memo)?;
        self.commit(m.counter);
        Some(m)
    }

    /// The highest counter matched on this channel. 0 until a memo matches.
    #[must_use]
    pub fn highest_counter(&self) -> u128 {
        self.window.highest()
    }

    /// The channel's identifier (§6).
    #[must_use]
    pub fn id(&self) -> &Bytes32 {
        &self.id
    }

    /// The lowest counter whose chain key this channel still holds: the window's lowest (§5).
    #[must_use]
    pub fn lowest_counter(&self) -> u128 {
        self.chain.counter()
    }

    /// The scanner's spending point.
    #[must_use]
    pub fn spending(&self) -> CompressedPoint {
        self.spending
    }

    /// Hand the channel over from counter `from` (§6). The other scanner finds the memos at
    /// `from` and above, and can derive nothing below it. Give it, with the handover, a block at
    /// or before the first memo at `from` or above, e.g. the opening's: it scans from there.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `from` is below [`Self::lowest_counter`], whose keys this channel
    /// no longer holds, or is 2¹²⁸ − 1, which no sender uses (§4).
    pub fn hand_over(&self, from: u128) -> Result<Handover, Error> {
        if from == u128::MAX {
            return Err(Error::Malformed);
        }
        Ok(Handover {
            channel_id: self.id,
            from,
            chain_key: self.chain.key_at(from).ok_or(Error::Malformed)?,
            spending: self.spending,
        })
    }

    /// Persisted form, role tag first: `0x02 ‖ channel_id(32) ‖ c_low(32) ‖ spending(33) ‖
    /// window`, where `window` is the core's [`Window::to_bytes`], `high(16) ‖ lookahead(4) ‖
    /// bitmap`, and `c_low` the chain key at the window's lowest counter. Secret.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            [
                &[ROLE_SCANNER][..],
                &self.id,
                self.chain.key(),
                self.spending.as_bytes(),
                &self.window.to_bytes(),
            ]
            .concat(),
        )
    }

    /// Restore from [`Self::to_bytes`]. A sender record fails at its first byte (§6).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] on a wrong role or length, an invalid point, a window record
    /// [`Window::from_bytes`] refuses, or a lookahead below [`SCAN_LOOKAHEAD`], which §5
    /// requires every scanner to try.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < RECORD_PREFIX_BYTES + WINDOW_HEADER_BYTES || bytes[0] != ROLE_SCANNER {
            return Err(Error::Malformed);
        }
        let (id, key) = record_keys(bytes)?;
        let spending = pqsa_ec::decode_point(&bytes[65..RECORD_PREFIX_BYTES])?;
        let window = Window::from_bytes(&bytes[RECORD_PREFIX_BYTES..])?;
        if window.lookahead() < SCAN_LOOKAHEAD {
            return Err(Error::Malformed);
        }
        Ok(Self::new(id, key, spending, window))
    }
}

/// A scanner's channels, live and retired, keyed by channel identifier. §5, §6.
///
/// Never holds a channel twice, live or retired, and matches memos against every live channel.
#[derive(Clone)]
pub struct ScannerChannels {
    channels: BTreeMap<Bytes32, ScannerChannel>,
    /// Retired channels (§6), with no window derived. Held so that the same key given again,
    /// e.g. by a replayed opening, does not add the channel anew.
    retired: BTreeMap<Bytes32, ScannerChannel>,
    lookahead: usize,
}

impl Default for ScannerChannels {
    fn default() -> Self {
        Self {
            channels: BTreeMap::new(),
            retired: BTreeMap::new(),
            lookahead: SCAN_LOOKAHEAD,
        }
    }
}

impl ScannerChannels {
    /// An empty book whose channels use `lookahead` instead of [`SCAN_LOOKAHEAD`]. §5 lets a
    /// scanner use a larger window, and §6's recovery uses one.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `lookahead` is below [`SCAN_LOOKAHEAD`] or above
    /// [`SCAN_LOOKAHEAD_MAX`].
    pub fn with_lookahead(lookahead: usize) -> Result<Self, Error> {
        if !(SCAN_LOOKAHEAD..=SCAN_LOOKAHEAD_MAX).contains(&lookahead) {
            return Err(Error::Malformed);
        }
        Ok(Self {
            channels: BTreeMap::new(),
            retired: BTreeMap::new(),
            lookahead,
        })
    }

    /// Open a channel just established (§2, §6): `h = 0`, nothing matched, and the chain key of
    /// counter 1 kept in place of `k_pairwise`. `false`, and nothing changed, if the channel is
    /// already held, live or retired: establishing the same key again does not reset the channel.
    ///
    /// Call it only for a key the recipient has established with the sender, never for one it
    /// has merely been shown. [`crate::scheme3::admit`] opens a channel from an ERC-8441
    /// payment, only once the payment's address has matched.
    pub fn open(&mut self, k_pairwise: &Bytes32, spending: CompressedPoint) -> bool {
        let id = channel_id(k_pairwise);
        if self.holds_id(&id) {
            return false;
        }
        let Ok(window) = Window::opened(self.lookahead) else {
            return false;
        };
        let chain = Chain::from_key(k_pairwise, window.lowest());
        self.channels.insert(
            id,
            ScannerChannel::new(id, Zeroizing::new(*chain.key()), spending, window),
        );
        true
    }

    /// Take over a channel handed over by another scanner (§6): its window starts at `from`,
    /// with every counter below counted as matched. `false`, and nothing changed, if the channel
    /// is already held, live or retired, or `from` is 0 or 2¹²⁸ − 1.
    ///
    /// The channel is then a late key (§6): scan the memos published since the block given with
    /// the handover, in order, before any later memo.
    pub fn take_over(&mut self, handover: Handover) -> bool {
        if self.holds_id(&handover.channel_id) {
            return false;
        }
        let Ok(window) = Window::handed_over(handover.from, self.lookahead) else {
            return false;
        };
        self.channels.insert(
            handover.channel_id,
            ScannerChannel::new(
                handover.channel_id,
                handover.chain_key,
                handover.spending,
                window,
            ),
        );
        true
    }

    /// Whether the channel of a key is held, live or retired.
    #[must_use]
    pub fn holds(&self, k_pairwise: &Bytes32) -> bool {
        self.holds_id(&channel_id(k_pairwise))
    }

    fn holds_id(&self, id: &Bytes32) -> bool {
        self.channels.contains_key(id) || self.retired.contains_key(id)
    }

    /// The live channel with this identifier, if held.
    #[must_use]
    pub fn get(&self, id: &Bytes32) -> Option<&ScannerChannel> {
        self.channels.get(id)
    }

    /// Match a memo against every live channel. The derived address must equal the
    /// announced one, so at most one channel and counter can match (a second would be a
    /// 160-bit collision).
    pub fn match_memo(&mut self, memo: &Memo) -> Option<Match> {
        let m = self.channels.values().find_map(|ch| ch.probe(memo))?;
        self.channels.get_mut(&m.channel_id)?.commit(m.counter);
        Some(m)
    }

    /// Hold a persisted live channel. `false`, and nothing changed, if it is already held, live
    /// or retired.
    pub fn restore(&mut self, channel: ScannerChannel) -> bool {
        let id = *channel.id();
        if self.holds_id(&id) {
            return false;
        }
        self.channels.insert(id, channel);
        true
    }

    /// Hold a persisted retired channel, as [`Self::retire`] left it. Restore retired channels
    /// with the live ones, before scanning, so that a replayed opening does not add them anew.
    /// `false`, and nothing changed, if it is already held, live or retired.
    pub fn restore_retired(&mut self, mut channel: ScannerChannel) -> bool {
        let id = *channel.id();
        if self.holds_id(&id) {
            return false;
        }
        channel.tags.clear();
        self.retired.insert(id, channel);
        true
    }

    /// Stop deriving a live channel's window (§6). The channel stays held, so the same key given
    /// again does not add it anew. `false` if no live channel has this identifier. A retired
    /// channel MUST NOT be presented to the user as live.
    pub fn retire(&mut self, id: &Bytes32) -> bool {
        let Some(mut channel) = self.channels.remove(id) else {
            return false;
        };
        channel.tags.clear();
        self.retired.insert(*id, channel);
        true
    }

    /// Derive a retired channel's window again. Then scan the channel's memos published since it
    /// was retired, in order, before any later memo (§6). `false` if no retired channel has this
    /// identifier.
    pub fn resume(&mut self, id: &Bytes32) -> bool {
        let Some(mut channel) = self.retired.remove(id) else {
            return false;
        };
        channel.reindex();
        self.channels.insert(*id, channel);
        true
    }

    /// Every live channel, for persistence.
    pub fn iter(&self) -> impl Iterator<Item = &ScannerChannel> {
        self.channels.values()
    }

    /// Every retired channel, for persistence.
    pub fn retired(&self) -> impl Iterator<Item = &ScannerChannel> {
        self.retired.values()
    }

    /// How many channels are live.
    #[must_use]
    pub fn len(&self) -> usize {
        self.channels.len()
    }

    /// Whether no channel is live. Retired channels may still be held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.channels.is_empty()
    }
}

// ------------------------------------------------------------------------------------------
// Recipient, §7
// ------------------------------------------------------------------------------------------

/// `stealth_sk = (spending_sk + H(ss)) mod n`, checked against the match's address. §7.
///
/// For a memo `ss` is `ss_i`. For a payment that established the channel, `ss` is that
/// payment's own secret and the formula is its own scheme's: ERC-8441's is this one.
///
/// A one-time key and its `ss` together give the master spending key; do not disclose both.
///
/// # Errors
///
/// [`Error::NoValidScalar`] if the derived scalar is invalid; [`Error::MasterKeyMismatch`] if
/// the key does not control the match's address.
pub fn spend_key(master: &Master, m: &Match) -> Result<SpendKey, Error> {
    let offset = offset_of(&m.shared_secret)?;
    let stealth_sk = pqsa_ec::add_scalars(&master.spending_seed, &offset)?;
    let stealth_pk = pqsa_ec::public_point(&stealth_sk)?;
    if pqsa_ec::address_of(&stealth_pk) != m.stealth_address {
        return Err(Error::MasterKeyMismatch);
    }
    let mut key = SpendKey::default();
    key.expose_secret_mut().copy_from_slice(stealth_sk.as_ref());
    Ok(key)
}

redacted_debug!(Master, secrets: [spending_seed], shown: []);
redacted_debug!(Match, secrets: [shared_secret, channel_key], shown: [stealth_address, counter, channel_id]);
redacted_debug!(Handover, secrets: [chain_key], shown: [channel_id, from, spending]);
redacted_debug!(SenderChannel, secrets: [chain], shown: [id, spending, counter]);
redacted_debug!(ScannerChannel, secrets: [chain, tags], shown: [id, spending, window]);

impl core::fmt::Debug for ScannerChannels {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The map's keys name channels, so only the count prints.
        f.debug_struct("ScannerChannels")
            .field("live", &self.channels.len())
            .field("retired", &self.retired.len())
            .field("lookahead", &self.lookahead)
            .finish()
    }
}
