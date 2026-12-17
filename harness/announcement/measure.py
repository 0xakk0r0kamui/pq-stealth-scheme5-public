#!/usr/bin/env python3
"""Live ERC-5564 announcement gas benchmark."""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from harness.erc5564 import (  # noqa: E402
    ANNOUNCER,
    ANNOUNCER_SHA256,
    install_announcer,
    native_token_metadata,
    send_announcement,
)
from harness.eip7623 import (  # noqa: E402
    INTRINSIC,
    STANDARD_TOKEN_GAS,
    all_nonzero_payload_bound,
    floor_binds,
    floor_gas,
    tokens,
)
from harness.evm import Anvil, HARDFORK, gas_used  # noqa: E402
from harness.runner import Benchmark, Context, main_one  # noqa: E402
from tools import derive_sizes  # noqa: E402


OUT = Path(__file__).resolve().parent / "measured.json"
FIXED_STEALTH = bytes.fromhex("6dbb67f21b650304b5f459833188f52db07c2b43")
# The amount in the token-metadata row: 1 ETH, the value `harness/payment` funds.
TOKEN_METADATA_AMOUNT = 10**18
# The blob form's versioned hash (ERC-BBBB Section 4). A placeholder of the right shape, version
# byte 0x01 then 31 bytes of SHA-256 output: the harness sends no blob, and the announcement's
# gas depends only on these bytes, not on what they commit to.
BLOB_VERSIONED_HASH = (
    b"\x01" + hashlib.sha256(b"harness: a placeholder, not a KZG commitment").digest()[1:]
)
# The field element the opening's `ct` starts at: 0, the first ciphertext in a blob.
BLOB_INDEX = 0


@dataclass(frozen=True)
class Case:
    name: str
    scheme_id: int
    kind: str
    stealth_address: bytes
    ephemeral_pub_key: bytes
    metadata: bytes


def _nonzero(length: int) -> bytes:
    return bytes(1 + index % 255 for index in range(length))


def _observation(receipt: dict, calldata: str) -> dict[str, int]:
    raw = bytes.fromhex(calldata.removeprefix("0x"))
    return {
        "calldata_bytes": len(raw),
        "zero_bytes": raw.count(0),
        "gas_used": gas_used(receipt),
    }


def _send(url: str, case: Case, *, zero_payload: bool = False) -> dict[str, int]:
    ephemeral_pub_key = (
        bytes(len(case.ephemeral_pub_key)) if zero_payload else case.ephemeral_pub_key
    )
    metadata = bytes(len(case.metadata)) if zero_payload else case.metadata
    receipt, calldata = send_announcement(
        url,
        case.scheme_id,
        "0x" + case.stealth_address.hex(),
        "0x" + ephemeral_pub_key.hex(),
        "0x" + metadata.hex(),
    )
    return _observation(receipt, calldata)


def _cases(context: Context) -> list[Case]:
    """schemeId 1 for reference, then the fixture channel's opening (a schemeId 3
    announcement), the same opening in ERC-BBBB's blob form, and its first memo (schemeId 5),
    each alone and with ERC-5564's token metadata.

    The blob form is the fixture opening with `ct` replaced by a versioned hash and an index:
    its `epk`, view tag and `stealthAddress` are real, and its versioned hash is a placeholder
    (`BLOB_VERSIONED_HASH`). The row is the announcement's gas alone; the blob it names would
    be carried by the same transaction and paid for in blob gas, which is not measured.

    schemeId 1 has no fixture -- ERC-5564 does not say what a classical announcement's bytes
    are, so there is nothing to derive one from -- and its row is therefore CONSTRUCTED: a
    payload of the right widths carrying no zero byte. It is a reference point for the ratio,
    not a sample of anything.

    The token-metadata rows append ERC-5564's native-token metadata for 1 ETH after the view
    tag, which ERC-WWWW Section 8 allows a sender to add.
    """
    fixture = context.fixture
    token = native_token_metadata(TOKEN_METADATA_AMOUNT)
    cases = [
        Case(
            "classical_reference",
            1,
            "constructed_reference",
            FIXED_STEALTH,
            _nonzero(33),
            _nonzero(1),
        )
    ]
    opening = fixture.opening
    blob_form = replace(
        opening,
        ephemeral_pub_key=opening.ephemeral_pub_key[:33]
        + BLOB_VERSIONED_HASH
        + BLOB_INDEX.to_bytes(2, "big"),
    )
    for label, shape_name, payment in (
        ("scheme3_opening", "schemeId 3 opening", opening),
        ("scheme3_opening_blob_form", "schemeId 3 opening, blob form", blob_form),
        ("scheme5_memo", "schemeId 5 memo", fixture.memo),
    ):
        shape = derive_sizes.SHAPES[shape_name]
        token_shape_name = f"{shape_name}, token metadata"
        token_shape = derive_sizes.SHAPES[token_shape_name]
        if payment.scheme_id != derive_sizes.SHAPE_SCHEME_ID[shape_name]:
            raise RuntimeError(f"fixture {label} is not announced under {shape_name}'s id")
        if (len(payment.ephemeral_pub_key), len(payment.metadata)) != shape:
            raise RuntimeError(f"fixture {label} does not match its wire shape")
        if (len(payment.ephemeral_pub_key), len(payment.metadata + token)) != token_shape:
            raise RuntimeError(f"token-metadata {label} does not match its wire shape")
        # The blob form's versioned hash is a placeholder, and its kind says so.
        kind = "real_sample_placeholder_hash" if payment is blob_form else "real_sample"
        cases += [
            Case(
                label,
                payment.scheme_id,
                kind,
                payment.stealth_address,
                payment.ephemeral_pub_key,
                payment.metadata,
            ),
            Case(
                f"{label}_token_metadata",
                derive_sizes.SHAPE_SCHEME_ID[token_shape_name],
                f"{kind}_plus_token",
                payment.stealth_address,
                payment.ephemeral_pub_key,
                payment.metadata + token,
            ),
        ]
    return cases


def collect(context: Context) -> dict:
    """Run each case and a same-shape all-zero payload probe."""
    cases = _cases(context)
    results = []
    diagnostics = []
    with Anvil() as node:
        install_announcer(node.url)
        for case in cases:
            transaction = _send(node.url, case)
            probe = _send(node.url, case, zero_payload=True)
            payload_zero_bytes = (
                case.ephemeral_pub_key.count(0) + case.metadata.count(0)
            )
            results.append(
                {
                    "name": case.name,
                    "scheme_id": case.scheme_id,
                    "kind": case.kind,
                    "ephemeral_pub_key_bytes": len(case.ephemeral_pub_key),
                    "metadata_bytes": len(case.metadata),
                    "payload_zero_bytes": payload_zero_bytes,
                    # Derived from the row beside it, never sent. See harness/eip7623.py.
                    "upper_bound_gas": all_nonzero_payload_bound(
                        transaction, payload_zero_bytes
                    ),
                    "transaction": transaction,
                }
            )
            diagnostics.append(
                {
                    "name": f"{case.name}_execution_probe",
                    "for_case": case.name,
                    "kind": "zero_dynamic_fields_probe",
                    "transaction": probe,
                }
            )
    _assert_accounting(results, diagnostics)
    return {
        "schema_version": 1,
        "benchmark": "announcement",
        "environment": {
            "hardfork": HARDFORK,
            "contract_address": ANNOUNCER,
            "contract_code_sha256": ANNOUNCER_SHA256,
        },
        "fixture": {
            "name": context.fixture.name,
            "sha256": context.fixture.sha256,
        },
        "results": results,
        "diagnostics": diagnostics,
    }


def _calldata_bytes(ephemeral_pub_key_bytes: int, metadata_bytes: int) -> int:
    padded_ephemeral_pub_key = 32 * ((ephemeral_pub_key_bytes + 31) // 32)
    padded_metadata = 32 * ((metadata_bytes + 31) // 32)
    return 4 + 4 * 32 + 32 + padded_ephemeral_pub_key + 32 + padded_metadata


def _assert_accounting(results: list[dict], diagnostics: list[dict]) -> None:
    """Assert ABI lengths and EIP-7623 directly over the live observations."""
    probes = {probe["for_case"]: probe["transaction"] for probe in diagnostics}
    for result in results:
        primary = result["transaction"]
        probe = probes[result["name"]]
        expected_calldata = _calldata_bytes(
            result["ephemeral_pub_key_bytes"], result["metadata_bytes"]
        )
        if primary["calldata_bytes"] != expected_calldata:
            raise RuntimeError(f"{result['name']}: wrong primary calldata length")
        if probe["calldata_bytes"] != expected_calldata:
            raise RuntimeError(f"{result['name']}: wrong diagnostic calldata length")

        probe_tokens = tokens(probe)
        execution = probe["gas_used"] - INTRINSIC - STANDARD_TOKEN_GAS * probe_tokens
        if execution < 0 or floor_binds(probe):
            raise RuntimeError(
                f"{result['name']}: diagnostic does not expose execution"
            )
        primary_tokens = tokens(primary)
        predicted = max(
            INTRINSIC + STANDARD_TOKEN_GAS * primary_tokens + execution,
            floor_gas(primary_tokens),
        )
        if primary["gas_used"] != predicted:
            raise RuntimeError(
                f"{result['name']}: EIP-7623 predicts {predicted}, "
                f"receipt says {primary['gas_used']}"
            )


def render(artifact: dict) -> str:
    """Print each measured row and the all-nonzero bound derived from it."""
    lines = [
        "ERC-5564 announcement gas, canonical runtime, Prague",
        "",
        f"{'case':<42}{'kind':<40}{'payload':>9}{'gasUsed':>10}{'rule':>10}"
        f"{'all-nonzero':>13}",
        "-" * 124,
    ]
    for result in artifact["results"]:
        primary = result["transaction"]
        lines.append(
            f"{result['name']:<42}{result['kind']:<40}"
            f"{result['ephemeral_pub_key_bytes'] + result['metadata_bytes']:>9}"
            f"{primary['gas_used']:>10}"
            f"{('floor' if floor_binds(primary) else 'standard'):>10}"
            f"{result['upper_bound_gas']:>13}"
        )
    lines += ["-" * 124,
              "all-nonzero is DERIVED from the row beside it, not a second measurement."]
    return "\n".join(lines)


BENCHMARK = Benchmark("announcement", OUT, collect, render)


if __name__ == "__main__":
    raise SystemExit(main_one(BENCHMARK))
