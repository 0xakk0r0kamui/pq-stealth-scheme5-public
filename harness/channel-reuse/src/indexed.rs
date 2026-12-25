//! Address-indexed scanner. Cache each candidate until it leaves
//! the baseline window. Only the chain at the window floor is kept as secret state.

use crate::{Address, crypto};
use pqsa_channel::{
    pairwise::{Chain, ROLE_SCANNER, SCAN_LOOKAHEAD, Window, channel_id},
    sap::{self, Match, Memo},
};
use pqsa_core::Bytes32;
use pqsa_ec::CompressedPoint;
use std::{collections::BTreeMap, time::Instant};
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
struct Candidate {
    id: Bytes32,
    counter: u128,
    tag: [u8; 1],
}

type Index = BTreeMap<Address, Vec<Candidate>>;

pub struct Channel {
    id: Bytes32,
    spending: CompressedPoint,
    window: Window,
    chain: Chain,
    // Reverse lookup permits eviction of unmatched counters below the floor.
    keys: BTreeMap<u128, Address>,
}

impl Channel {
    fn new(id: Bytes32, key: &Bytes32, spending: CompressedPoint) -> Self {
        let window = Window::opened(SCAN_LOOKAHEAD).expect("baseline lookahead");
        Self {
            id,
            spending,
            chain: Chain::from_key(key, window.lowest()),
            window,
            keys: BTreeMap::new(),
        }
    }

    pub fn lowest_counter(&self) -> u128 {
        self.chain.counter()
    }

    #[cfg(test)]
    fn spending(&self) -> CompressedPoint {
        self.spending
    }

    /// Same secret record as sap::ScannerChannel::to_bytes. Both indexes are disposable.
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

    fn commit(&mut self, counter: u128) -> u128 {
        let top = self
            .window
            .highest()
            .saturating_add(self.window.lookahead() as u128);
        self.window.commit(counter);
        self.chain.advance(self.window.lowest());
        top
    }

    fn evict(&mut self, counter: u128, mut remove: impl FnMut(u128, Address)) {
        remove(
            counter,
            self.keys.remove(&counter).expect("indexed counter"),
        );
        while let Some((&oldest, _)) = self.keys.first_key_value() {
            if oldest >= self.lowest_counter() {
                break;
            }
            let (counter, key) = self.keys.pop_first().unwrap();
            remove(counter, key);
        }
    }

    fn entering(&self, previous_top: u128) -> Vec<(u128, Zeroizing<Bytes32>)> {
        // Committing a counter may close gaps but never reopens them. Only the
        // region above the previous upper bound can contain new candidates.
        let entering = self.window.candidates().filter(|&c| c > previous_top);
        self.chain.secrets(sap::DS_PAYMENT, entering)
    }
}

impl Channel {
    fn extend(&mut self, index: &mut Index, previous_top: u128) -> u64 {
        let mut derivations = 0;
        for (counter, secret) in self.entering(previous_top) {
            derivations += 1;
            let Ok(memo) = crypto::try_memo(&secret, &self.spending) else {
                continue; // The baseline probe also skips invalid offsets/point sums.
            };
            self.keys.insert(counter, memo.stealth_address);
            index
                .entry(memo.stealth_address)
                .or_default()
                .push(Candidate {
                    id: self.id,
                    counter,
                    tag: memo.view_tag,
                });
        }
        derivations
    }
}

#[derive(Default)]
pub struct Scanner {
    channels: BTreeMap<Bytes32, Channel>,
    index: Index,
    pub index_ns: u64,
    pub address_derivations: u64,
}

impl Scanner {
    pub fn open(&mut self, key: &Bytes32, spending: CompressedPoint) -> bool {
        let id = channel_id(key);
        if self.channels.contains_key(&id) {
            return false;
        }
        let mut channel = Channel::new(id, key, spending);
        let at = Instant::now();
        self.address_derivations += channel.extend(&mut self.index, 0);
        self.index_ns += crypto::elapsed_ns(at);
        self.channels.insert(id, channel);
        true
    }

    pub fn match_memo(&mut self, memo: &Memo) -> Option<Match> {
        // The stored address and tag already authenticate the candidate. Resolve
        // any bucket ties in the same order as ScannerChannels::match_memo.
        let &Candidate { id, counter, .. } = self
            .index
            .get(&memo.stealth_address)?
            .iter()
            .filter(|c| c.tag == memo.view_tag)
            .min_by_key(|c| (c.id, c.counter))?;
        let ch = self.channels.get_mut(&id)?;
        let shared_secret = ch.chain.secret_at(sap::DS_PAYMENT, counter)?;
        let top = ch.commit(counter);

        let at = Instant::now();
        ch.evict(counter, |removed, address| {
            let bucket = self.index.get_mut(&address).expect("indexed address");
            bucket.retain(|c| c.id != id || c.counter != removed);
            if bucket.is_empty() {
                self.index.remove(&address);
            }
        });
        self.address_derivations += ch.extend(&mut self.index, top);
        self.index_ns += crypto::elapsed_ns(at);
        Some(Match {
            stealth_address: memo.stealth_address,
            shared_secret,
            counter,
            channel_id: id,
            channel_key: None,
        })
    }

    pub fn candidates(&self) -> usize {
        self.index.values().map(Vec::len).sum()
    }

    #[cfg(feature = "allocation-audit")]
    pub(crate) fn release_lookup(&mut self) {
        drop(std::mem::take(&mut self.index));
        for ch in self.channels.values_mut() {
            drop(std::mem::take(&mut ch.keys));
        }
    }

    pub fn record_bytes(&self) -> usize {
        self.channels.values().map(|c| c.to_bytes().len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqsa_channel::sap::ScannerChannels;

    fn compare(reference: &mut ScannerChannels, indexed: &mut Scanner, memo: &Memo) {
        let a = reference.match_memo(memo);
        let b = indexed.match_memo(memo);
        assert_eq!(
            a.as_ref()
                .map(|m| (m.channel_id, m.counter, m.stealth_address)),
            b.as_ref()
                .map(|m| (m.channel_id, m.counter, m.stealth_address))
        );
        if let (Some(a), Some(b)) = (a, b) {
            assert!(a.shared_secret == b.shared_secret);
        }
        for c in reference.iter() {
            let channel = &indexed.channels[c.id()];
            assert!(c.to_bytes() == channel.to_bytes());
            assert_eq!(c.lowest_counter(), channel.lowest_counter());
            assert_eq!(c.spending(), channel.spending());
            assert!(channel.keys.keys().copied().eq(channel.window.candidates()));
        }
    }

    #[test]
    fn global_index_agrees_with_reference_under_gaps_reordering_and_replay() {
        let p = pqsa_ec::public_point(&[0x11; 32]).unwrap();
        let mut reference = ScannerChannels::default();
        let mut indexed = Scanner::default();
        let mut senders = Vec::new();
        for n in 1..=8 {
            let k = [n; 32];
            reference.open(&k, p);
            indexed.open(&k, p);
            senders.push(sap::SenderChannel::new(Zeroizing::new(k), p));
        }
        for round in 0..5 {
            let mut messages = Vec::new();
            for s in &mut senders {
                let included = s.next_counter() - 1;
                for _ in 0..4 {
                    messages.push(s.pay(included, None).unwrap().unwrap());
                }
            }
            if round % 2 == 0 {
                messages.reverse();
            }
            for m in messages.iter().chain(messages.iter()) {
                compare(&mut reference, &mut indexed, m);
            }
        }
    }

    #[test]
    fn each_in_order_hit_derives_one_new_address() {
        let p = pqsa_ec::public_point(&[0x11; 32]).unwrap();
        let mut scanner = Scanner::default();
        for n in 1..=3 {
            assert!(scanner.open(&[n; 32], p));
            assert_eq!(scanner.address_derivations, u64::from(n) * 20);
        }
        let mut sender = sap::SenderChannel::new(Zeroizing::new([2; 32]), p);
        for counter in 1..=60 {
            let memo = sender.pay(counter - 1, None).unwrap().unwrap();
            let mut bad = memo;
            bad.view_tag[0] ^= 1;
            assert!(scanner.match_memo(&bad).is_none());
            assert_eq!(scanner.match_memo(&memo).unwrap().counter, counter);
            assert!(scanner.match_memo(&memo).is_none());
            assert_eq!(scanner.address_derivations, 60 + counter as u64);
            assert_eq!(scanner.candidates(), 60);
        }
    }

    #[test]
    fn advancing_floor_evicts_unmatched_candidates_but_preserves_gaps() {
        let p = pqsa_ec::public_point(&[0x11; 32]).unwrap();
        let key = [0x26; 32];
        let mut reference = ScannerChannels::default();
        let mut scanner = Scanner::default();
        assert!(reference.open(&key, p));
        assert!(scanner.open(&key, p));
        for (counter, expected_derivations) in [
            (21, 20),
            (20, 40),
            (3, 40),
            (40, 60),
            (19, 60),
            (21, 60),
            (21, 60),
            (61, 60),
            (60, 80),
        ] {
            let memo = crypto::memo(&sap::payment_secret(&key, counter), &p);
            compare(&mut reference, &mut scanner, &memo);
            assert_eq!(scanner.address_derivations, expected_derivations);
            assert_eq!(
                scanner.candidates(),
                scanner.channels[&channel_id(&key)].keys.len()
            );
            assert!(!scanner.open(&key, p));
        }
    }
}
