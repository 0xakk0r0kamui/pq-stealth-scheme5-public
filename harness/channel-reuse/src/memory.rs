//! Feature-gated process-wide Rust allocation audit for a single-threaded bench.
//! Never link this allocator into ordinary CPU benchmarks.

use super::{Config, CryptoMetrics, Process, Recipient, Scanner, process, stream};
use pqsa_channel::pairwise::{SCAN_LOOKAHEAD, WINDOW_HEADER_BYTES};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    mem::size_of,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

#[global_allocator]
static ALLOCATOR: AuditAllocator = AuditAllocator;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static REQUESTED: AtomicUsize = AtomicUsize::new(0);

struct AuditAllocator;

fn allocated(size: usize) {
    ALLOCATIONS.fetch_add(1, Relaxed);
    REQUESTED.fetch_add(size, Relaxed);
    let current = LIVE.fetch_add(size, Relaxed) + size;
    PEAK.fetch_max(current, Relaxed);
}

// SAFETY: Every operation forwards its unchanged pointer and layout to System.
// The counters use only atomics. They perform no allocations or callbacks.
unsafe impl GlobalAlloc for AuditAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: GlobalAlloc's caller supplied this valid layout.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            allocated(layout.size());
        }
        ptr
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Same layout and zeroing contract as System.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            allocated(layout.size());
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: The original allocation was forwarded to System.
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size(), Relaxed);
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: The original allocation is from System; the caller supplies its
        // matching layout and a valid new size. Failure preserves the old block.
        let new_ptr = unsafe { System.realloc(ptr, layout, size) };
        if !new_ptr.is_null() {
            LIVE.fetch_sub(layout.size(), Relaxed);
            allocated(size);
        }
        new_ptr
    }
}

#[derive(Serialize)]
struct Phase {
    live_before_bytes: usize,
    live_after_bytes: usize,
    peak_extra_bytes: usize,
    allocation_calls: usize,
    requested_bytes: usize,
    process: Process,
}

fn measure<T>(f: impl FnOnce() -> T) -> (T, Phase) {
    let start = LIVE.load(Relaxed);
    let calls = ALLOCATIONS.load(Relaxed);
    let bytes = REQUESTED.load(Relaxed);
    PEAK.store(start, Relaxed);
    let value = f();
    let phase = Phase {
        live_before_bytes: start,
        live_after_bytes: LIVE.load(Relaxed),
        peak_extra_bytes: PEAK.load(Relaxed) - start,
        allocation_calls: ALLOCATIONS.load(Relaxed) - calls,
        requested_bytes: REQUESTED.load(Relaxed) - bytes,
        process: process(),
    };
    (value, phase)
}

#[derive(Serialize)]
struct Inventory {
    encoded_record_bytes: usize,
    candidate_records: usize,
    chain_anchor_bytes: usize,
    address_index_entries: usize,
    tag_index_entries: usize,
    reverse_index_entries: usize,
}
fn inventory(scanner: &Scanner, n: usize) -> Inventory {
    let count = scanner.candidates();
    let has_channels = scanner.uses_channels();
    Inventory {
        encoded_record_bytes: if has_channels {
            n * (1 + 32 + 32 + 33 + WINDOW_HEADER_BYTES + SCAN_LOOKAHEAD.div_ceil(8))
        } else {
            0
        },
        candidate_records: count,
        chain_anchor_bytes: if has_channels { n * 32 } else { 0 },
        address_index_entries: if matches!(scanner, Scanner::Indexed(_)) {
            count
        } else {
            0
        },
        tag_index_entries: if matches!(scanner, Scanner::Reference(_)) {
            count
        } else {
            0
        },
        reverse_index_entries: if matches!(scanner, Scanner::Indexed(_)) {
            count
        } else {
            0
        },
    }
}
fn lookup_bytes(scanner: Scanner) -> Option<usize> {
    let before = LIVE.load(Relaxed);
    match scanner {
        Scanner::Fresh => Some(0),
        Scanner::Reference(_) => None,
        Scanner::Indexed(mut scanner) => {
            scanner.release_lookup();
            Some(before - LIVE.load(Relaxed))
        }
    }
}

pub(super) fn audit(cfg: &Config) -> Value {
    let baseline = process();
    let (recipient, view) = measure(|| Recipient::new(cfg.trial));
    // Prepare roots outside the scanner allocation interval. Root storage is
    // transient sender-side fixture data, never included in scanner live bytes.
    let n = cfg.relationships;
    let (roots, roots_phase) = measure(|| {
        (0..if cfg.kind == crate::scanner::Kind::Fresh {
            0
        } else {
            n
        })
            .map(|r| cfg.root(r))
            .collect::<Vec<_>>()
    });
    let ((mut scanner, _), setup) = measure(|| Scanner::prepare_roots(cfg, &recipient, &roots));
    drop(roots);
    let initial = inventory(&scanner, n);
    let setup_live = setup.live_after_bytes - setup.live_before_bytes;

    let ((events, sender_before, sender_after), input) = measure(|| stream(cfg, &recipient));
    let input_live = input.live_after_bytes - input.live_before_bytes;
    let mut stats = CryptoMetrics::default();
    let mut matched = 0;
    let (_, scan) = measure(|| {
        for event in &events {
            let hit = scanner.scan(&recipient, &event.wire, &mut stats);
            let actual = hit.map(|m| (m.stealth_address, m.channel_id, m.counter));
            assert_eq!(actual, event.expected);
            matched += usize::from(actual.is_some());
        }
    });
    assert_eq!(matched, cfg.messages);
    let final_state = inventory(&scanner, n);
    let scan_live = setup_live + scan.live_after_bytes - scan.live_before_bytes;
    let scan_peak = setup_live + scan.peak_extra_bytes;
    let event_count = events.len();
    drop(events);
    // Serialization and JSON construction may allocate temporary buffers. Verify
    // encoded lengths after all headline peaks have already been captured.
    let (size, sizing) = measure(|| scanner.size());
    assert_eq!(
        size,
        (
            final_state.candidate_records,
            final_state.encoded_record_bytes
        )
    );
    let lookup = lookup_bytes(scanner);
    assert_eq!(LIVE.load(Relaxed), view.live_after_bytes);
    drop(recipient);
    assert_eq!(LIVE.load(Relaxed), view.live_before_bytes);

    let phases = json!({
        "baseline": baseline, "recipient": view, "fixture_roots": roots_phase,
        "setup": setup, "input": input, "scan": scan, "record_sizing": sizing,
    });
    let memory = json!({
        "initial": initial, "final": final_state, "phases": phases,
        "scanner_setup_live_bytes": setup_live, "scanner_scan_live_bytes": scan_live,
        "scanner_setup_peak_bytes": setup.peak_extra_bytes, "scanner_scan_peak_bytes": scan_peak,
        "scanner_peak_bytes": setup.peak_extra_bytes.max(scan_peak),
        "final_lookup_heap_bytes": lookup,
        "recipient_live_bytes": view.live_after_bytes - view.live_before_bytes,
        "recipient_inline_bytes": size_of::<Recipient>(),
        "scanner_enum_inline_bytes": size_of::<Scanner>(),
        "cached_decapsulation_key_inline_bytes": size_of::<<ml_kem::MlKem1024 as ml_kem::kem::Kem>::DecapsulationKey>(),
        "tracking_seed_bytes": 96, "meta_address_bytes": 1634,
        "input_live_bytes": input_live,
    });
    json!({
        "scanner": cfg.kind.name(), "relationships": n, "payments": cfg.messages,
        "unrelated": cfg.unrelated, "trial": cfg.trial, "events": event_count, "matched": matched,
        "initial_scanner_record_bytes": initial.encoded_record_bytes,
        "scanner_record_bytes": final_state.encoded_record_bytes,
        "initial_sender_record_bytes": sender_before, "sender_record_bytes": sender_after,
        "memory": memory,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "process-wide allocator requires --ignored --test-threads=1"]
    fn scanner_allocations_are_released_and_records_match_the_codec() {
        for scanner in ["fresh", "reference", "indexed"] {
            let cfg = Config::parse(
                &[
                    "--scanner",
                    scanner,
                    "--relationships",
                    "2",
                    "--payments",
                    "4",
                    "--memory",
                ]
                .map(String::from),
            )
            .unwrap();
            let row = audit(&cfg);
            let m = &row["memory"];
            let live = m["scanner_scan_live_bytes"].as_u64().unwrap();
            assert!(m["scanner_peak_bytes"].as_u64().unwrap() >= live);
            assert_eq!(row["matched"], 4);
            if scanner == "fresh" {
                assert_eq!(live, 0);
            } else {
                assert!(live > 0);
                assert_eq!(row["scanner_record_bytes"], 242);
                assert_eq!(m["final"]["chain_anchor_bytes"], 64);
            }
            if scanner == "indexed" {
                let lookup = m["final_lookup_heap_bytes"].as_u64().unwrap();
                assert!(lookup > 0 && lookup < live);
            }
        }
    }
}
