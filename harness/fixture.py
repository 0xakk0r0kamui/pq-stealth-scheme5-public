"""Real deterministic schemeId 5 fixture produced by the Rust implementation: a recipient's
schemeId 3 meta-address and schemeId 5 options entry (Section 2 of ERC-KKKK and ERC-BBBB),
then one channel's opening (a schemeId 3 payment, counter 0) and first memo (counter 1)."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path

from harness.evm import run
from tools import derive_sizes


ROOT = Path(__file__).resolve().parent.parent
COMMAND = [
    "cargo",
    "run",
    "-q",
    "--example",
    "emit_channel_json",
    "-p",
    "pqsa-channel",
    "--locked",
]
PAYMENT_FIELDS = {
    "scheme_id",
    "counter",
    "stealth_address",
    "spend_key",
    "ephemeral_pub_key",
    "metadata",
}


def _hex(value: object, field: str, size: int) -> bytes:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise RuntimeError(f"fixture field {field} is not 0x-prefixed hex")
    try:
        decoded = bytes.fromhex(value[2:])
    except ValueError as exc:
        raise RuntimeError(f"fixture field {field} is not valid hex") from exc
    if len(decoded) != size:
        raise RuntimeError(
            f"fixture field {field} is {len(decoded)} bytes, expected {size}"
        )
    return decoded


@dataclass(frozen=True)
class Payment:
    """One announced payment on the fixture channel, with the key that spends it."""

    scheme_id: int
    counter: int
    stealth_address: bytes
    spend_key: bytes
    ephemeral_pub_key: bytes
    metadata: bytes


@dataclass(frozen=True)
class Fixture:
    """One identified schemeId 5 fixture: the recipient's registry entries and a channel's
    first two payments."""

    name: str
    sha256: str
    scheme_id: int
    base_scheme_id: int
    meta_address: bytes
    registry_entry: bytes
    opening: Payment
    memo: Payment


def _payment(
    body: object, label: str, shape: tuple[int, int], scheme_id: int, counter: int
) -> Payment:
    if not isinstance(body, dict) or set(body) != PAYMENT_FIELDS:
        raise RuntimeError(f"fixture {label} does not match the payment schema")
    if body["scheme_id"] != scheme_id:
        raise RuntimeError(
            f"fixture {label} is announced under schemeId {body['scheme_id']}, not {scheme_id}"
        )
    if body["counter"] != counter:
        raise RuntimeError(f"fixture {label} is at counter {body['counter']}, not {counter}")
    return Payment(
        scheme_id=scheme_id,
        counter=counter,
        stealth_address=_hex(body["stealth_address"], f"{label}.stealth_address", 20),
        spend_key=_hex(body["spend_key"], f"{label}.spend_key", 32),
        ephemeral_pub_key=_hex(
            body["ephemeral_pub_key"], f"{label}.ephemeral_pub_key", shape[0]
        ),
        metadata=_hex(body["metadata"], f"{label}.metadata", shape[1]),
    )


def generate() -> Fixture:
    """Run and strictly decode the deterministic Rust fixture generator."""
    try:
        body = json.loads(run(COMMAND, cwd=ROOT))
    except json.JSONDecodeError as exc:
        raise RuntimeError("fixture generator did not emit valid JSON") from exc
    fields = {"name", "scheme_id", "base_scheme_id", "meta_address", "registry_entry",
              "opening", "memo"}
    if not isinstance(body, dict) or set(body) != fields:
        raise RuntimeError("fixture output does not match the fixture schema")
    if (body["name"] != "scheme5-demo" or body["scheme_id"] != 5
            or body["base_scheme_id"] != 3):
        raise RuntimeError("fixture output has an unknown identity")

    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    meta_address = _hex(
        body["meta_address"], "meta_address", derive_sizes.META["schemeId 3"][0]
    )
    registry_entry = _hex(
        body["registry_entry"], "registry_entry", derive_sizes.META["schemeId 5"][0]
    )
    # Checked here, apart from the Rust that made it: the entry opts into both options, the
    # channel (0x01) and the blob form (0x02), and sets no other bit (Section 2 of either ERC).
    if registry_entry != b"\x03":
        raise RuntimeError("fixture options entry is not the channel and blob options")
    return Fixture(
        name=body["name"],
        sha256=hashlib.sha256(canonical).hexdigest(),
        scheme_id=body["scheme_id"],
        base_scheme_id=body["base_scheme_id"],
        meta_address=meta_address,
        registry_entry=registry_entry,
        opening=_payment(
            body["opening"],
            "opening",
            derive_sizes.SHAPES["schemeId 3 opening"],
            3,
            0,
        ),
        memo=_payment(
            body["memo"], "memo", derive_sizes.SHAPES["schemeId 5 memo"], 5, 1
        ),
    )
