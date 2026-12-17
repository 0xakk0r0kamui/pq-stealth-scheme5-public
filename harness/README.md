# Gas benchmarks

We measure gas from the Rust schemeId 5 fixture (`cargo run --example emit_channel_json -p pqsa-channel`) on a fresh Prague Anvil, with the ERC-5564 and ERC-6538 runtime bytecode pinned. Every figure is the `gasUsed` of a real transaction's receipt.

The three benchmarks:
- `announcement`: standalone ERC-5564 `announce()` calls, i.e. the classical reference, the fixture channel's opening (a schemeId 3 announcement), the same opening in ERC-BBBB's blob form, and its first memo (schemeId 5), each also with ERC-5564's token metadata. The blob form's versioned hash is a placeholder and no blob is sent, so its rows are the announcement's gas alone, without blob gas
- `registration`: the first `registerKeys` on the canonical ERC-6538 registry, one fresh registrant per row, i.e. the classical reference, the recipient's schemeId 3 meta-address, and its 1-byte schemeId 5 options entry (Section 2 of ERC-KKKK and ERC-BBBB)
- `payment`: announce, fund the stealth address and spend with the derived key, for the opening (schemeId 3, counter 0) and for the memo (schemeId 5, counter 1)

From the repository root:

```bash
python3 harness/bench.py all --check
python3 harness/bench.py all --update
```

`--check` reruns every transaction and fails unless every receipt matches `measured.json`, and `--update` rewrites those files. Pass `announcement`, `registration` or `payment` instead of `all` for one benchmark.

Each `measured.json` stores the hardfork, the contract and fixture identities, and per row the calldata length, the zero-byte count and `gasUsed`. A row also carries `payload_zero_bytes` and `upper_bound_gas`, i.e. what the same transaction would cost with no zero byte in its payload. `harness/eip7623.py` derives that figure from the row beside it, so it is the only published number that is not a receipt.

The committed `measured.json` files were written by `python3 harness/bench.py all --update` on Anvil from Foundry 1.5.1-stable, at the Prague hardfork, and `--check` passes against them.
