# Channel reuse benchmarks

These benchmarks measure receiver scanning costs and test blob publication with
real transactions. They extend the [gas collectors](../README.md), which measure
announcement, registration, funding and spending costs. Captured results are in
[measured.json](measured.json), against protocol baseline `414a886`.

`scan` compares fresh ERC-8441 payments with the two scanner strategies in
[ERC-WWWW Section 5](../../spec/ERC-WWWW-schemeid5.md#5-scanner): the production
scanner's per-channel tag lookup and an experimental global address index.
Each path must find the expected payments and reject the unrelated traffic.
All paths cache the recipient's expanded ML-KEM decapsulation key.

The synthetic workload has 64 payments and 64 unrelated announcements: 32
ERC-8441 openings and 32 memos. The channel scanners start with 128 established
channels; 64 receive one memo each and 64 receive none. Fresh payments require
96 decapsulations, including the unrelated openings; the channel scanners require
32. Channel opening and confirmation are outside this measurement.

The table gives medians across trial seeds 0, 1 and 2 on one Intel Xeon E5-2696 v4
core, using rustc 1.94.1 in release mode. Setup builds the scanner's initial tag or
address indexes. Scan time includes matching and state updates; setup, fixture
generation and checks against expected results are outside it.
Heap use comes from a separate instrumented run with seed 0 and excludes recipient
keys and fixtures. Encoded state is the serialized channel record size.

| Scanner | Setup (ms) | Scan (ms) | Live scanner heap (B) | Encoded state (B) |
| --- | ---: | ---: | ---: | ---: |
| Fresh ERC-8441 payments | <0.001 | 33.889 | 0 | 0 |
| Per-channel tag lookup | 5.943 | 108.217 | 358,048 | 15,488 |
| Global address index | 329.858 | 17.346 | 1,127,872 | 15,488 |

The tag scanner takes longer than fresh payments despite fewer decapsulations:
an unrelated memo still requires a lookup in every live channel. Precomputing
addresses reduces scan time, with a larger initial cost and cache. Both channel
scanners encode the same state; the lookup caches account for their different
heap use. This workload does not establish how many payments amortize that setup.

Differential tests compare the address index with the production scanner through
gaps, reordering, replays and window advancement, including matched secrets and
serialized state. They check that the optimization preserves the scanner's
behavior. The cached opening path is also checked against the production code,
including spending from its matches.

`blob` extends the announcement collector's placeholder-hash case by submitting
the ciphertext in a real type-3 transaction. It checks transaction inclusion,
the announcement event, blob bytes, commitment and proofs. The announced hash
and index must reconstruct the original opening's `epk || ct` from the returned
blob. The index regression changes the reference while leaving the blob intact;
the collector must reject it even when the blob and its proofs are valid.

Local Prague and BPO2 runs produced the same gas figures, without optional token
metadata:

| Announcement | Execution gas | Blob gas |
| --- | ---: | ---: |
| ERC-8441 calldata form | 88,170 | 0 |
| ERC-8441 blob form | 29,181 | 131,072 |
| ERC-WWWW memo | 26,961 | 0 |

The opening and memo are controls using the same payment fixture and announcer.
The blob sample uses a real commitment and index 1; its calldata differs from the
existing collector's 29,169-gas placeholder-hash sample at index 0. Execution gas
and blob gas have separate prices. This run puts one ciphertext in one blob and
pays the full blob gas; it measures no batching savings or network retrieval time.

`--fork` selects the local Anvil schedule. BPO2 means Blob Parameter Only 2;
the parameters are listed in [EIP-8135](https://eips.ethereum.org/EIPS/eip-8135).

| Fork | Blob target per block | Maximum blobs per block |
| --- | ---: | ---: |
| Prague | 6 | 9 |
| BPO2 | 14 | 21 |

Each transaction carries one blob. Prague uses the legacy wrapper; BPO2's 128 cell
proofs are verified with c-kzg 2.1.8. The client is an ephemeral loopback Anvil.
Node blob prices describe that local client.

Run from the repository root:

```sh
python3 -B harness/channel-reuse/bench.py check
python3 -B harness/channel-reuse/bench.py scan
python3 -B harness/channel-reuse/bench.py scan --memory --trials 1
python3 -B harness/channel-reuse/bench.py blob --fork prague
python3 -B harness/channel-reuse/bench.py blob --fork bpo2
```

`check` runs the production library tests and harness regressions, plus formatting
and lint checks. `--relationships`, `--payments`, `--unrelated` and `--trials`
change the scan workload. Trials run in separate CPU-pinned processes; timing
and allocation measurements use separate builds. Reports retain per-event latency
for workloads of at most 1,000 events and use nearest-rank percentiles.

Each measurement writes one report under ignored `results/`; `--output` selects
another file. Reports include source hashes, raw trials and environment metadata.
The reference snapshot records the displayed measurements, their trial values and
source hashes. Memory reports distinguish heap, encoded state, caches and process
RSS. The production scanner's isolated lookup allocation and candidate-probe counts
are unavailable through its public API and remain null.

Dependencies must be cached for `--offline`. Scanning requires Linux `taskset` and
`/proc`; blob publication also needs Anvil and Cast. Accounts use public demo keys.
