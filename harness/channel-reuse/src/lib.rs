//! Measurements of the repository's channel implementation.
pub mod bench;
mod crypto;
mod indexed;
mod scanner;

type Address = [u8; 20];

fn percentile(sorted: &[u64], percent: usize) -> Option<u64> {
    assert!((1..=100).contains(&percent));
    (percent * sorted.len())
        .div_ceil(100)
        .checked_sub(1)
        .map(|i| sorted[i])
}

fn fixture_seed(seed: u64, index: u64, bytes: usize) -> zeroize::Zeroizing<Vec<u8>> {
    let mut master = [0x53; 32];
    master[..8].copy_from_slice(&seed.to_be_bytes());
    // Keep the existing fixture domain so retained measurements use the same keys.
    pqsa_core::keygen_seed(&master, 3, b"scheme5-comparison/fixtures/v1", index, bytes)
        .expect("fixed fixture seed dimensions")
}

#[cfg(test)]
mod tests {
    #[test]
    fn nearest_rank_preserves_small_sample_tails() {
        assert_eq!(super::percentile(&[], 95), None);
        assert_eq!(super::percentile(&[7], 95), Some(7));
        let samples: Vec<_> = (1..=10).collect();
        for (p, expected) in [(1, 1), (50, 5), (95, 10), (99, 10), (100, 10)] {
            assert_eq!(super::percentile(&samples, p), Some(expected));
        }
    }
}
