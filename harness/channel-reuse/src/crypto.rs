//! Composition of baseline public APIs. Cached decapsulation follows crates/kem's existing
//! RustCrypto calls, moving only seed expansion out of the per-announcement hot path.

use ml_kem::{Decapsulate, MlKem1024 as Params, Seed, kem::Kem};
use pqsa_channel::{
    pairwise::channel_id,
    sap::{self, Match, Memo},
    scheme3::{self, MetaAddress, Opening},
};
use pqsa_core::Bytes32;
use pqsa_ec::CompressedPoint;
use pqsa_kem::{Kem as _, MlKem1024};
use serde::Serialize;
use std::time::Instant;
use zeroize::Zeroizing;

#[derive(Clone, Debug, Default, Serialize)]
pub struct CryptoMetrics {
    pub kem_decapsulations: u64,
    pub kem_ns: u64,
    pub ecdh_calls: u64,
    pub ecdh_ns: u64,
    pub address_derivations: u64,
    pub address_ns: u64,
    pub opening_matches: u64,
}

pub fn elapsed_ns(at: Instant) -> u64 {
    at.elapsed().as_nanos().min(u64::MAX as u128) as u64
}

pub fn memo(secret: &Bytes32, spending: &CompressedPoint) -> Memo {
    try_memo(secret, spending).expect("valid fixture offset and point sum")
}

pub fn try_memo(secret: &Bytes32, spending: &CompressedPoint) -> Result<Memo, pqsa_core::Error> {
    // The baseline's private stealth_address_of is composed from these same public primitives.
    let offset = sap::offset_of(secret)?;
    let point = pqsa_ec::public_point(&offset)?;
    let address = pqsa_ec::add_points(spending, &point)?;
    Ok(Memo {
        stealth_address: pqsa_ec::address_of(&address),
        view_tag: sap::view_tag_of(secret),
    })
}

pub struct Recipient {
    pub meta: MetaAddress,
    #[cfg(test)]
    pub master: sap::Master,
    pub tracking: scheme3::Tracking,
    cached: <Params as Kem>::DecapsulationKey,
}

impl Recipient {
    pub fn new(seed: u64) -> Self {
        let (meta, master, tracking) = scheme3::keygen(&crate::fixture_seed(seed, 0, 128)).unwrap();
        let cached = <Params as Kem>::DecapsulationKey::from_seed(
            Seed::try_from(tracking.kem_seed.as_slice()).unwrap(),
        );
        #[cfg(not(test))]
        drop(master);
        Self {
            meta,
            #[cfg(test)]
            master,
            tracking,
            cached,
        }
    }

    pub fn authenticate(
        &self,
        opening: &Opening,
        channel: bool,
        stats: &mut CryptoMetrics,
    ) -> Option<Match> {
        let at = Instant::now();
        let ec = pqsa_ec::ecdh(&self.tracking.viewing_ec_seed, &opening.epk).ok()?;
        stats.ecdh_calls += 1;
        stats.ecdh_ns += elapsed_ns(at);
        let at = Instant::now();
        let ct = ml_kem::Ciphertext::<Params>::try_from(opening.ct()).ok()?;
        let pq = Zeroizing::new(self.cached.decapsulate(&ct));
        let pq: &Bytes32 = pq.as_slice().try_into().ok()?;
        stats.kem_decapsulations += 1;
        stats.kem_ns += elapsed_ns(at);
        let ss = scheme3::payment_secret(
            &ec,
            pq,
            &opening.epk,
            opening.ct(),
            &self.meta.viewing_ec,
            self.meta.ek(),
        )
        .ok()?;
        if sap::view_tag_of(&ss) != opening.view_tag {
            return None;
        }
        let at = Instant::now();
        let derived = memo(&ss, &self.meta.spending);
        stats.address_derivations += 1;
        stats.address_ns += elapsed_ns(at);
        if derived.stealth_address != opening.stealth_address {
            return None;
        }
        let key = channel.then(|| {
            scheme3::channel_key(
                &ec,
                pq,
                &opening.epk,
                opening.ct(),
                &self.meta.viewing_ec,
                self.meta.ek(),
            )
            .unwrap()
        });
        stats.opening_matches += 1;
        Some(Match {
            stealth_address: opening.stealth_address,
            shared_secret: ss,
            counter: 0,
            channel_id: key.as_ref().map_or([0; 32], |k| channel_id(k)),
            channel_key: key,
        })
    }

    pub fn opening(
        &self,
        seed: u64,
        index: u64,
        channel: bool,
    ) -> (Opening, Option<Zeroizing<Bytes32>>) {
        let bytes = crate::fixture_seed(seed, index + 1, 64);
        let esk: &Bytes32 = bytes[..32].try_into().unwrap();
        let epk = pqsa_ec::public_point(esk).unwrap();
        let ec = pqsa_ec::ecdh(esk, &self.meta.viewing_ec).unwrap();
        let (ct, pq) = MlKem1024::encapsulate(self.meta.ek(), &bytes[32..]).unwrap();
        let ss =
            scheme3::payment_secret(&ec, &pq, &epk, &ct, &self.meta.viewing_ec, self.meta.ek())
                .unwrap();
        let address = memo(&ss, &self.meta.spending);
        let key = channel.then(|| {
            scheme3::channel_key(&ec, &pq, &epk, &ct, &self.meta.viewing_ec, self.meta.ek())
                .unwrap()
        });
        (
            Opening::new(epk, ct, address.view_tag, address.stealth_address).unwrap(),
            key,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cached_and_channel_free_paths_match_the_baseline_and_spend() {
        let r = Recipient::new(5);
        for i in 0..12 {
            let seed = crate::fixture_seed(5, i + 1, 64);
            let (reference, _) = scheme3::open(&r.meta, &seed).unwrap();
            let (opening, key) = r.opening(5, i, true);
            assert_eq!(opening, reference);
            let reference_scanner = scheme3::bind(&r.tracking, &r.meta).unwrap();
            let baseline = scheme3::authenticate(&reference_scanner, &opening).unwrap();
            let mut stats = CryptoMetrics::default();
            for channel in [false, true] {
                let m = r.authenticate(&opening, channel, &mut stats).unwrap();
                assert_eq!(*m.shared_secret, *baseline.shared_secret);
                if channel {
                    assert_eq!(m.channel_key, key);
                } else {
                    assert!(m.channel_key.is_none());
                }
                let sk = sap::spend_key(&r.master, &m).unwrap();
                let point =
                    pqsa_ec::public_point(sap::spend_key_bytes(&sk).try_into().unwrap()).unwrap();
                assert_eq!(pqsa_ec::address_of(&point), opening.stealth_address);
            }
            let mut wrong = opening.clone();
            wrong.stealth_address[0] ^= 1;
            assert!(r.authenticate(&wrong, false, &mut stats).is_none());
            wrong = opening;
            wrong.view_tag[0] ^= 1;
            assert!(r.authenticate(&wrong, true, &mut stats).is_none());
        }
    }
}
