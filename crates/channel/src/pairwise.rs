//! A channel's counters and window, whatever established its key: ERC-WWWW Sections 3, 4, 5
//! and 6 (`spec/ERC-WWWW-schemeid5.md`). A bare section number in this module is that
//! document's.
//!
//! Both parties start from a 32-byte channel key `k`. This module walks the channel's hash chain
//! from `k` ([`Chain`]), names a channel without its key ([`channel_id`]), counts a sender's
//! counters ([`Counter`]), and keeps a scanner's window ([`Window`]). It knows nothing about
//! addresses, view tags or ERC-5564: [`crate::sap`] composes these pieces and supplies the test
//! that decides a match.

use std::collections::BTreeSet;

use pqsa_core::{Bytes32, Error};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Width of a counter in [`counter_secret`]. A counter is never published. §3.
/// `u128::to_be_bytes` is exactly this encoding.
pub const COUNTER_BYTES: usize = 16;
const _: () = assert!(COUNTER_BYTES == core::mem::size_of::<u128>());

/// A channel's first counter. Counter 0 is never derived: it is the slot of a payment that
/// established the channel, if one did (§3).
pub const FIRST_COUNTER: u128 = 1;

/// §5's `SCAN_LOOKAHEAD`: how far above the highest matched counter a scanner tries, and how
/// far below it it still accepts a message that arrived out of order.
pub const SCAN_LOOKAHEAD: usize = 20;

/// The reference's operational ceiling on a scanner's window. Not normative: §6 lets a
/// scanner use a larger window, and this bound only stops a corrupt local record from
/// demanding a huge allocation before any policy sees it.
pub const SCAN_LOOKAHEAD_MAX: usize = 1 << 16;

/// Role tag for persisted SENDER state: the first byte of a sender's record. §6.
pub const ROLE_SENDER: u8 = 0x01;
/// Role tag for persisted SCANNER state: the first byte of a scanner's record. §6.
pub const ROLE_SCANNER: u8 = 0x02;

/// Bytes of [`Window::to_bytes`] before its bitmap: `high(16) ‖ lookahead(4)`.
pub const WINDOW_HEADER_BYTES: usize = COUNTER_BYTES + 4;

/// The chain step's domain separator (§3): `c_i = SHA256(DS_chain ‖ c_(i−1) ‖ u128be(i))`.
pub const DS_CHAIN: &[u8] = b"pq-stealth/pairwise-chain/v1";

/// The domain separator of a channel's identifier (§6).
pub const DS_CHANNEL_ID: &[u8] = b"pq-stealth/pairwise-id/v1";

/// `SHA256(label ‖ k ‖ u128be(counter))`: the secret under `label` at `counter`. §3's chain step
/// is this function under [`DS_CHAIN`], and its payment secret this function of the chain key
/// under [`crate::sap::DS_PAYMENT`].
///
/// `k` and the counter have fixed lengths, so distinct labels give distinct hash inputs
/// without a length prefix.
#[must_use]
pub fn counter_secret(label: &[u8], k: &Bytes32, counter: u128) -> Zeroizing<Bytes32> {
    let mut h = Sha256::new();
    h.update(label);
    h.update(k);
    h.update(counter.to_be_bytes());
    let digest = Zeroizing::new(h.finalize());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

/// `SHA256("pq-stealth/pairwise-id/v1" ‖ k)`: a name for the channel of key `k` that gives none
/// of its secrets. A scanner keeps it to recognise the key if it is given again after the key
/// itself is erased (§6).
#[must_use]
pub fn channel_id(k: &Bytes32) -> Bytes32 {
    let mut h = Sha256::new();
    h.update(DS_CHANNEL_ID);
    h.update(k);
    h.finalize().into()
}

// ------------------------------------------------------------------------------------------
// The hash chain, §3
// ------------------------------------------------------------------------------------------

/// A channel's hash chain, held at one counter `i`: the chain key `c_i`. §3.
///
/// `c_0` is the channel key and `c_i = SHA256(DS_chain ‖ c_(i−1) ‖ u128be(i))`. The chain only
/// moves forward, and each move overwrites the key it leaves, so a holder keeps no key, and can
/// derive no secret, below its counter.
#[derive(Clone)]
pub struct Chain {
    counter: u128,
    key: Zeroizing<Bytes32>,
}

impl Chain {
    /// The chain of channel key `k`, moved to `counter`. Nothing below `counter` is kept,
    /// `k` included; the caller erases its own copy of `k`.
    #[must_use]
    pub fn from_key(k: &Bytes32, counter: u128) -> Self {
        let mut chain = Self::resume(0, Zeroizing::new(*k));
        chain.advance(counter);
        chain
    }

    /// A chain key kept or handed over, at `counter`.
    #[must_use]
    pub fn resume(counter: u128, key: Zeroizing<Bytes32>) -> Self {
        Self { counter, key }
    }

    /// The counter the chain is held at.
    #[must_use]
    pub fn counter(&self) -> u128 {
        self.counter
    }

    /// The chain key at [`Self::counter`]. Secret: it derives every secret from that counter on.
    #[must_use]
    pub fn key(&self) -> &Bytes32 {
        &self.key
    }

    /// Move forward to `counter`, overwriting every key on the way. A counter at or below the
    /// chain's changes nothing: the keys below it are gone.
    pub fn advance(&mut self, counter: u128) {
        while self.counter < counter {
            self.counter += 1;
            self.key = counter_secret(DS_CHAIN, &self.key, self.counter);
        }
    }

    /// The chain key at `counter`, without moving the chain. [`None`] below the chain.
    #[must_use]
    pub fn key_at(&self, counter: u128) -> Option<Zeroizing<Bytes32>> {
        if counter < self.counter {
            return None;
        }
        let mut walk = self.clone();
        walk.advance(counter);
        Some(walk.key)
    }

    /// The secret under `label` at `counter`, `SHA256(label ‖ c_counter ‖ u128be(counter))`,
    /// without moving the chain. [`None`] below the chain.
    #[must_use]
    pub fn secret_at(&self, label: &[u8], counter: u128) -> Option<Zeroizing<Bytes32>> {
        let key = self.key_at(counter)?;
        Some(counter_secret(label, &key, counter))
    }

    /// The secret under `label` at each of `counters`, which run in increasing order, in one
    /// walk. Counters below the chain are left out.
    pub fn secrets(
        &self,
        label: &[u8],
        counters: impl Iterator<Item = u128>,
    ) -> Vec<(u128, Zeroizing<Bytes32>)> {
        let mut walk = self.clone();
        counters
            .filter(|&c| c >= self.counter)
            .map(|c| {
                walk.advance(c);
                (c, counter_secret(label, &walk.key, c))
            })
            .collect()
    }
}

/// The key is [`Zeroizing`], and the counter is no secret.
impl zeroize::ZeroizeOnDrop for Chain {}

impl core::fmt::Debug for Chain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Chain")
            .field("counter", &self.counter)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

// ------------------------------------------------------------------------------------------
// Sender, §4
// ------------------------------------------------------------------------------------------

/// A sender's next unused counter on one channel. §4.
///
/// Counters are handed out once each, in increasing order, from [`FIRST_COUNTER`]. Persist the
/// counter before announcing the memo that uses it: a repeated counter repeats an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counter {
    next: u128,
}

impl Default for Counter {
    fn default() -> Self {
        Self {
            next: FIRST_COUNTER,
        }
    }
}

impl Counter {
    /// A channel just opened: the next counter is [`FIRST_COUNTER`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Hand out the next counter and move past it.
    ///
    /// # Errors
    ///
    /// [`Error::CounterExhausted`] if the counter would reach 2¹²⁸ − 1, which §4 forbids so
    /// that the next counter still fits in 16 bytes. Nothing changes.
    pub fn take(&mut self) -> Result<u128, Error> {
        let counter = self.next;
        if counter == u128::MAX {
            return Err(Error::CounterExhausted);
        }
        self.next = counter + 1;
        Ok(counter)
    }

    /// The next unused counter.
    #[must_use]
    pub fn next(&self) -> u128 {
        self.next
    }

    /// Persisted form: the next counter, 16 bytes big-endian.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; COUNTER_BYTES] {
        self.next.to_be_bytes()
    }

    /// Restore from [`Self::to_bytes`].
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] on a wrong length, or a counter below [`FIRST_COUNTER`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let next = u128::from_be_bytes(bytes.try_into().map_err(|_| Error::Malformed)?);
        if next < FIRST_COUNTER {
            return Err(Error::Malformed);
        }
        Ok(Self { next })
    }
}

// ------------------------------------------------------------------------------------------
// Scanner, §5
// ------------------------------------------------------------------------------------------

/// A scanner's window on one channel. §5.
///
/// It keeps the highest matched counter `high` (0 when opened) and the counters it has matched
/// in `(high − L, high]`, where `L` is its lookahead. Counter 0 counts as matched, since it is
/// never derived. The candidates are every counter `c ≥ 1` with `high − L < c ≤ high + L` that
/// is not matched: above `high` for the sender's next memos, below it for a memo
/// included out of order.
///
/// The window does not decide a match. [`crate::sap`] tries [`Self::candidates`] with its own
/// test and reports a hit with [`Self::commit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    high: u128,
    matched: BTreeSet<u128>,
    lookahead: usize,
}

impl Window {
    /// The window of a channel just opened: `high = 0`, and counter 0 matched. §5, §6.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `lookahead` is outside `1..=`[`SCAN_LOOKAHEAD_MAX`].
    pub fn opened(lookahead: usize) -> Result<Self, Error> {
        Self::handed_over(FIRST_COUNTER, lookahead)
    }

    /// The window of a channel handed over at counter `from` (§6): `high = from − 1`, and every
    /// counter below `from` matched, so the first counter tried is `from`. [`Self::opened`] is
    /// `from` = 1.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `from` is 0 or 2¹²⁸ − 1, which no sender uses (§4), or
    /// `lookahead` is outside `1..=`[`SCAN_LOOKAHEAD_MAX`].
    pub fn handed_over(from: u128, lookahead: usize) -> Result<Self, Error> {
        if from < FIRST_COUNTER
            || from == u128::MAX
            || !(1..=SCAN_LOOKAHEAD_MAX).contains(&lookahead)
        {
            return Err(Error::Malformed);
        }
        let high = from - 1;
        let floor = high.saturating_sub(lookahead as u128 - 1);
        Self::new(high, (floor..=high).collect(), lookahead)
    }

    fn new(high: u128, matched: BTreeSet<u128>, lookahead: usize) -> Result<Self, Error> {
        if !(1..=SCAN_LOOKAHEAD_MAX).contains(&lookahead) {
            return Err(Error::Malformed);
        }
        let mut w = Self {
            high,
            matched,
            lookahead,
        };
        w.trim();
        Ok(w)
    }

    /// The lowest counter still inside the band below `high`.
    fn floor(&self) -> u128 {
        self.high.saturating_sub(self.lookahead as u128 - 1)
    }

    /// Forget matched counters that fell below the band.
    fn trim(&mut self) {
        let floor = self.floor();
        self.matched.retain(|&c| c >= floor);
    }

    /// The counters to try, in increasing order. The top is capped at 2¹²⁸ − 2, the highest
    /// counter a sender can use (§4).
    pub fn candidates(&self) -> impl Iterator<Item = u128> + '_ {
        let top = self
            .high
            .saturating_add(self.lookahead as u128)
            .min(u128::MAX - 1);
        (self.floor().max(FIRST_COUNTER)..=top).filter(move |c| !self.matched.contains(c))
    }

    /// Record a match at `counter` and move the window: `high` becomes `counter` if it is
    /// greater. Call it only for a counter [`Self::candidates`] gave and the match test
    /// accepted.
    pub fn commit(&mut self, counter: u128) {
        self.matched.insert(counter);
        if counter > self.high {
            self.high = counter;
        }
        self.trim();
    }

    /// The highest matched counter. 0 until a memo matches.
    #[must_use]
    pub fn highest(&self) -> u128 {
        self.high
    }

    /// The lowest counter the window still tries, or `high + 1` if it tries none. A scanner
    /// keeps its chain at this counter (§5): no candidate is below it, and it never moves down.
    #[must_use]
    pub fn lowest(&self) -> u128 {
        self.candidates()
            .next()
            .unwrap_or_else(|| self.high.saturating_add(1))
    }

    /// The window's lookahead `L`.
    #[must_use]
    pub fn lookahead(&self) -> usize {
        self.lookahead
    }

    /// Persisted form: `high(16) ‖ lookahead(4) ‖ bitmap`, both numbers big-endian. The bitmap
    /// has `ceil(lookahead / 8)` bytes, and bit `j` (byte `j / 8`, bit `j % 8`) records whether
    /// counter `high − j` is matched.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let lookahead = u32::try_from(self.lookahead).expect("bounded by new()");
        let mut bitmap = vec![0u8; self.lookahead.div_ceil(8)];
        for j in 0..self.lookahead {
            let Some(c) = self.high.checked_sub(j as u128) else {
                break;
            };
            if self.matched.contains(&c) {
                bitmap[j / 8] |= 1 << (j % 8);
            }
        }
        [
            &self.high.to_be_bytes()[..],
            &lookahead.to_be_bytes(),
            &bitmap,
        ]
        .concat()
    }

    /// Restore from [`Self::to_bytes`].
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] on a wrong length, a lookahead outside `1..=`[`SCAN_LOOKAHEAD_MAX`]
    /// (checked before anything is allocated), `high` = 2¹²⁸ − 1, which no sender uses (§4), or
    /// a bitmap that does not mark `high` matched, marks a counter below 0, or leaves counter 0
    /// unmatched inside the band.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < WINDOW_HEADER_BYTES {
            return Err(Error::Malformed);
        }
        let high = u128::from_be_bytes(
            bytes[..COUNTER_BYTES]
                .try_into()
                .map_err(|_| Error::Malformed)?,
        );
        let lookahead = u32::from_be_bytes(
            bytes[COUNTER_BYTES..WINDOW_HEADER_BYTES]
                .try_into()
                .map_err(|_| Error::Malformed)?,
        ) as usize;
        if high == u128::MAX
            || !(1..=SCAN_LOOKAHEAD_MAX).contains(&lookahead)
            || bytes.len() != WINDOW_HEADER_BYTES + lookahead.div_ceil(8)
        {
            return Err(Error::Malformed);
        }
        let bitmap = &bytes[WINDOW_HEADER_BYTES..];
        let mut matched = BTreeSet::new();
        for j in 0..bitmap.len() * 8 {
            if bitmap[j / 8] & (1 << (j % 8)) == 0 {
                continue;
            }
            match high.checked_sub(j as u128) {
                Some(c) if j < lookahead => {
                    matched.insert(c);
                }
                _ => return Err(Error::Malformed),
            }
        }
        if !matched.contains(&high) || (high < lookahead as u128 && !matched.contains(&0)) {
            return Err(Error::Malformed);
        }
        Self::new(high, matched, lookahead)
    }
}

#[cfg(test)]
mod tests {
    //! The counters and the window on their own: a match is whatever the test says it is.

    use super::*;

    #[test]
    fn distinct_labels_give_distinct_secrets() {
        let k = [7u8; 32];
        let a = counter_secret(b"pq-stealth/pairwise-payment/v1", &k, 1);
        assert_ne!(
            *a,
            *counter_secret(b"pq-stealth/pairwise-payment/v2", &k, 1)
        );
        assert_ne!(
            *a,
            *counter_secret(b"pq-stealth/pairwise-payment/v1", &k, 2)
        );
        assert_eq!(
            *a,
            *counter_secret(b"pq-stealth/pairwise-payment/v1", &k, 1)
        );
    }

    #[test]
    fn the_chain_only_moves_forward() {
        let k = [7u8; 32];
        let c1 = counter_secret(DS_CHAIN, &k, 1);
        let c2 = counter_secret(DS_CHAIN, &c1, 2);
        let mut chain = Chain::from_key(&k, 0);
        assert_eq!((chain.counter(), chain.key()), (0, &k));
        chain.advance(2);
        assert_eq!((chain.counter(), chain.key()), (2, &*c2));
        chain.advance(1);
        assert_eq!(chain.counter(), 2, "a chain never moves back");
        assert!(chain.key_at(1).is_none() && chain.secret_at(DS_CHAIN, 1).is_none());
        assert_eq!(
            *Chain::resume(2, c2.clone()).key_at(5).unwrap(),
            *Chain::from_key(&k, 5).key()
        );
        assert_eq!(
            *chain.secret_at(b"label", 4).unwrap(),
            *counter_secret(b"label", Chain::from_key(&k, 4).key(), 4)
        );
        let walked = chain.secrets(b"label", [1, 2, 4, 9].into_iter());
        assert_eq!(
            walked.iter().map(|(c, _)| *c).collect::<Vec<_>>(),
            [2, 4, 9]
        );
        for (c, ss) in walked {
            assert_eq!(*ss, *chain.secret_at(b"label", c).unwrap());
        }
        assert_eq!(chain.counter(), 2, "reading ahead does not move the chain");
        assert_ne!(channel_id(&k), *c1);
        assert!(format!("{chain:?}").contains("[REDACTED]"));
    }

    #[test]
    fn a_counter_starts_at_1_and_stops_below_the_top() {
        let mut c = Counter::new();
        assert_eq!((c.take(), c.take(), c.next()), (Ok(1), Ok(2), 3));
        let mut top = Counter::from_bytes(&(u128::MAX - 1).to_be_bytes()).unwrap();
        assert_eq!(top.take(), Ok(u128::MAX - 1));
        assert_eq!(top.take(), Err(Error::CounterExhausted));
        assert_eq!(top.next(), u128::MAX, "an exhausted counter does not move");
        assert_eq!(
            Counter::from_bytes(&0u128.to_be_bytes()),
            Err(Error::Malformed)
        );
        assert_eq!(Counter::from_bytes(&[1u8; 15]), Err(Error::Malformed));
    }

    #[test]
    fn the_window_moves_with_whatever_the_test_accepts() {
        let l = 4usize;
        let mut w = Window::opened(l).unwrap();
        assert_eq!(w.candidates().collect::<Vec<_>>(), [1, 2, 3, 4]);
        w.commit(3);
        // Band (3 − 4, 3] = {0..3}; 3 matched. Above: 4..=7.
        assert_eq!(w.candidates().collect::<Vec<_>>(), [1, 2, 4, 5, 6, 7]);
        w.commit(7);
        // Band (3, 7]: 4, 5, 6 unmatched; 3 fell out of the band.
        assert_eq!(w.candidates().collect::<Vec<_>>(), [4, 5, 6, 8, 9, 10, 11]);
        assert_eq!(w.highest(), 7);
        let restored = Window::from_bytes(&w.to_bytes()).unwrap();
        assert_eq!(restored, w);
        assert_eq!(Window::opened(0), Err(Error::Malformed));
        assert_eq!(
            Window::opened(SCAN_LOOKAHEAD_MAX + 1),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn a_handed_over_window_starts_at_its_counter() {
        let mut w = Window::handed_over(6, 4).unwrap();
        assert_eq!(w.highest(), 5);
        assert_eq!(w.candidates().collect::<Vec<_>>(), [6, 7, 8, 9]);
        assert_eq!(w.lowest(), 6);
        assert_eq!(Window::from_bytes(&w.to_bytes()).unwrap(), w);
        w.commit(8);
        assert_eq!(w.candidates().collect::<Vec<_>>(), [6, 7, 9, 10, 11, 12]);
        assert_eq!(w.lowest(), 6);
        w.commit(6);
        w.commit(7);
        assert_eq!(w.lowest(), 9);
        assert_eq!(Window::handed_over(1, 4), Window::opened(4));
        assert_eq!(Window::handed_over(0, 4), Err(Error::Malformed));
        assert_eq!(Window::handed_over(u128::MAX, 4), Err(Error::Malformed));
        let top = Window::handed_over(u128::MAX - 1, 4).unwrap();
        assert_eq!(top.candidates().collect::<Vec<_>>(), [u128::MAX - 1]);
    }

    #[test]
    fn the_lowest_counter_never_moves_down() {
        let mut w = Window::opened(4).unwrap();
        let mut low = w.lowest();
        for c in [3, 1, 7, 5, 4, 6, 2, 11, 9, 8, 10] {
            if w.candidates().any(|x| x == c) {
                w.commit(c);
            }
            assert!(w.lowest() >= low, "after {c}");
            low = w.lowest();
        }
    }

    #[test]
    fn a_corrupt_window_record_is_refused() {
        let good = Window::opened(SCAN_LOOKAHEAD).unwrap().to_bytes();
        assert_eq!(good.len(), WINDOW_HEADER_BYTES + SCAN_LOOKAHEAD.div_ceil(8));
        let mut short = good.clone();
        short.pop();
        let mut no_high = good.clone();
        no_high[WINDOW_HEADER_BYTES] = 0;
        let mut below_zero = good.clone();
        below_zero[WINDOW_HEADER_BYTES] |= 0b10;
        let mut top = good.clone();
        top[..COUNTER_BYTES].fill(0xff);
        let mut no_zero = good.clone();
        no_zero[COUNTER_BYTES - 1] = 1;
        for bad in [
            &good[..WINDOW_HEADER_BYTES - 1],
            &short,
            &no_high,
            &below_zero,
            &top,
            &no_zero,
        ] {
            assert_eq!(Window::from_bytes(bad), Err(Error::Malformed));
        }
    }
}
