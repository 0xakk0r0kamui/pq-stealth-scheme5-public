//! One scanner per process. Fixtures, validation and serialization are outside scan timers.
mod fixture;
use crate::{
    crypto::{CryptoMetrics, Recipient, elapsed_ns},
    fixture_seed,
    scanner::{Kind, Scanner, Wire},
};
use fixture::stream;
use pqsa_channel::{pairwise::SCAN_LOOKAHEAD, sap::Match};
use pqsa_core::Bytes32;
use serde::Serialize;
use serde_json::{Value, json};
use std::{collections::BTreeSet, str::FromStr, time::Instant};
use zeroize::Zeroizing;

#[cfg(feature = "allocation-audit")]
#[path = "memory.rs"]
mod memory;

struct Config {
    kind: Kind,
    relationships: usize,
    messages: usize,
    unrelated: usize,
    trial: u64,
    memory: bool,
}
fn integer<T: FromStr>(flag: &str, value: &str) -> Result<T, String> {
    value
        .parse()
        .map_err(|_| format!("invalid value for {flag}: {value}"))
}
impl Config {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut cfg = Self {
            kind: Kind::Indexed,
            relationships: 16,
            messages: 16,
            unrelated: 1,
            trial: 0,
            memory: false,
        };
        let mut args = args.iter();
        while let Some(flag) = args.next() {
            if flag == "--memory" {
                cfg.memory = true;
                continue;
            }
            let value = args
                .next()
                .ok_or_else(|| format!("missing value for {flag}"))?;
            match flag.as_str() {
                "--scanner" => cfg.kind = value.parse()?,
                "--relationships" => cfg.relationships = integer(flag, value)?,
                "--payments" => cfg.messages = integer(flag, value)?,
                "--unrelated" => cfg.unrelated = integer(flag, value)?,
                "--trial" => cfg.trial = integer(flag, value)?,
                _ => return Err(format!("unknown scanner option {flag}")),
            }
        }
        if cfg.relationships == 0 || cfg.messages == 0 {
            return Err("relationships and payments must be positive".into());
        }
        cfg.unrelated
            .checked_add(1)
            .and_then(|n| n.checked_mul(cfg.messages))
            .ok_or("event count overflow")?;
        Ok(cfg)
    }
    fn root(&self, index: usize) -> Zeroizing<Bytes32> {
        let bytes = fixture_seed(self.trial ^ 0x524f4f54, index as u64, 32);
        Zeroizing::new(bytes.as_slice().try_into().unwrap())
    }
}
impl Scanner {
    fn prepare(cfg: &Config, recipient: &Recipient) -> (Self, u64) {
        let roots: Vec<_> = (0..if cfg.kind == Kind::Fresh {
            0
        } else {
            cfg.relationships
        })
            .map(|r| cfg.root(r))
            .collect();
        Self::prepare_roots(cfg, recipient, &roots)
    }
    fn prepare_roots(
        cfg: &Config,
        recipient: &Recipient,
        roots: &[Zeroizing<Bytes32>],
    ) -> (Self, u64) {
        let at = Instant::now();
        let mut scanner = Self::new(cfg.kind);
        for root in roots {
            assert!(scanner.open(root, recipient.meta.spending));
        }
        (scanner, elapsed_ns(at))
    }
    fn scan(
        &mut self,
        recipient: &Recipient,
        wire: &Wire,
        stats: &mut CryptoMetrics,
    ) -> Option<Match> {
        match wire {
            Wire::Opening(o) => recipient.authenticate(o, self.uses_channels(), stats),
            Wire::Memo(m) => self.match_memo(m),
        }
    }
    fn size(&self) -> (usize, usize) {
        (self.candidates(), self.record_bytes())
    }
}

#[derive(Serialize)]
struct Process {
    rss_kib: Option<u64>,
    hwm_kib: Option<u64>,
}
fn process() -> Process {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let get = |field: &str| -> Option<u64> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(field))?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    };
    Process {
        rss_kib: get("VmRSS:"),
        hwm_kib: get("VmHWM:"),
    }
}

pub fn run(args: &[String]) -> Result<Value, String> {
    let cfg = Config::parse(args)?;
    #[cfg(all(feature = "allocation-audit", not(test)))]
    if !cfg.memory {
        return Err("use the standard build for timing".into());
    }
    if cfg.memory {
        #[cfg(feature = "allocation-audit")]
        return Ok(memory::audit(&cfg));
        #[cfg(not(feature = "allocation-audit"))]
        return Err("--memory requires --features allocation-audit".into());
    }
    let at = Instant::now();
    let recipient = Recipient::new(cfg.trial);
    let recipient_setup_ns = elapsed_ns(at);
    let baseline_rss_kib = process().rss_kib;
    let (mut scanner, setup_ns) = Scanner::prepare(&cfg, &recipient);
    let setup_rss_kib = process().rss_kib;
    let (initial_candidates, initial_record_bytes) = scanner.size();
    let initial_index_ns = if let Scanner::Indexed(s) = &scanner {
        s.index_ns
    } else {
        0
    };
    let (events, sender_before, sender_after) = stream(&cfg, &recipient);
    // A rejected tag warms the path without consuming the valid payment.
    let mut changed = events[0].wire.clone();
    match &mut changed {
        Wire::Opening(o) => o.view_tag[0] ^= 1,
        Wire::Memo(m) => m.view_tag[0] ^= 1,
    }
    assert!(
        scanner
            .scan(&recipient, &changed, &mut CryptoMetrics::default())
            .is_none()
    );
    let mut stats = CryptoMetrics::default();
    let mut times = Vec::with_capacity(events.len());
    let (mut matched, mut opening_ns, mut foreign_ns, mut foreign_openings) = (0, 0, 0, 0);
    for event in &events {
        let at = Instant::now();
        let hit = scanner.scan(&recipient, &event.wire, &mut stats);
        let ns = elapsed_ns(at);
        times.push(ns);
        if event.expected.is_none() {
            foreign_ns += ns;
            foreign_openings += usize::from(matches!(event.wire, Wire::Opening(_)));
        }
        if matches!(event.wire, Wire::Opening(_)) {
            opening_ns += ns;
        }
        let actual = hit.map(|m| (m.stealth_address, m.channel_id, m.counter));
        assert_eq!(actual, event.expected);
        matched += usize::from(actual.is_some());
    }
    assert_eq!(matched, cfg.messages);
    let process = process();
    let (candidates, record_bytes) = scanner.size();
    assert_eq!(
        candidates,
        if cfg.kind == Kind::Fresh {
            0
        } else {
            cfg.relationships * SCAN_LOOKAHEAD
        }
    );
    let mut addresses = BTreeSet::new();
    let mut counters = BTreeSet::new();
    for (address, id, counter) in events.iter().filter_map(|e| e.expected) {
        assert!(addresses.insert(address), "reused address");
        if counter > 0 {
            assert!(counters.insert((id, counter)), "reused counter");
        }
    }
    let foreign = events.len() - matched;
    let openings = foreign_openings + if cfg.kind == Kind::Fresh { matched } else { 0 };
    assert_eq!(stats.kem_decapsulations, openings as u64);
    assert_eq!(stats.ecdh_calls, openings as u64);
    let total_ns: u64 = times.iter().sum();
    let mut sorted = times.clone();
    sorted.sort_unstable();
    let q = |p| crate::percentile(&sorted, p).unwrap();
    let (index_ns, index_derivations) = match &scanner {
        Scanner::Indexed(s) => (s.index_ns, Some(s.address_derivations)),
        Scanner::Fresh => (0, Some(0)),
        // The production scanner does not expose candidate-probe counters.
        Scanner::Reference(_) => (0, None),
    };
    Ok(json!({
        "benchmark": "steady_state_scanner", "scanner": cfg.kind.name(),
        "relationships": cfg.relationships, "payments": cfg.messages, "unrelated": cfg.unrelated, "trial": cfg.trial,
        "events": events.len(), "matched": matched, "unrelated_openings": foreign_openings, "unrelated_memos": foreign - foreign_openings,
        "recipient_setup_ns": recipient_setup_ns, "setup_ns": setup_ns,
        "setup_index_ns": initial_index_ns, "scan_index_ns": index_ns - initial_index_ns, "index_ns": index_ns,
        "time_ns": total_ns, "opening_ns": opening_ns, "memo_ns": total_ns - opening_ns,
        "unrelated_scan_ns": foreign_ns, "relevant_scan_ns": total_ns - foreign_ns,
        "throughput_events_per_s": events.len() as f64 * 1e9 / total_ns.max(1) as f64,
        "p50_ns": q(50), "p95_ns": q(95), "p99_ns": q(99),
        "baseline_rss_kib": baseline_rss_kib, "setup_rss_kib": setup_rss_kib,
        "rss_kib": process.rss_kib, "peak_rss_kib": process.hwm_kib,
        "initial_candidates": initial_candidates, "candidates": candidates,
        "initial_scanner_record_bytes": initial_record_bytes, "scanner_record_bytes": record_bytes,
        "initial_sender_record_bytes": sender_before, "sender_record_bytes": sender_after,
        "index_address_derivations": index_derivations, "opening_crypto": stats,
        "latencies_ns": (times.len() <= 1000).then_some(times),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_scanners_match_the_same_payments_and_foreign_stream() {
        for kind in ["fresh", "reference", "indexed"] {
            let args = [
                "--scanner",
                kind,
                "--relationships",
                "2",
                "--payments",
                "48",
                "--unrelated",
                "2",
            ]
            .map(String::from);
            let result = run(&args).unwrap();
            assert_eq!(result["matched"], 48);
            assert_eq!(result["unrelated_openings"], 48);
            assert_eq!(result["unrelated_memos"], 48);
            assert_eq!(
                result["opening_crypto"]["kem_decapsulations"],
                if kind == "fresh" { 96 } else { 48 }
            );
        }
    }
    #[test]
    fn unsupported_scanners_and_empty_workloads_are_errors() {
        for args in [
            vec!["--scanner", "B20"],
            vec!["--payments", "0"],
            vec!["--relationships", "0"],
            vec!["--adoption", "50"],
        ] {
            assert!(
                Config::parse(&args.into_iter().map(String::from).collect::<Vec<_>>()).is_err()
            );
        }
    }
}
