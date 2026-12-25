"""Real type-3 announcements on ephemeral Anvil nodes, using the canonical announcer."""

from dataclasses import replace
from pathlib import Path
import json
import tempfile
from unittest.mock import patch

from harness import erc5564, evm
from harness.runner import Context

HERE = Path(__file__).resolve().parent
BLOB_GAS = 131072


def blob_command(ciphertext, *args, **kwargs):
    return evm.run(
        [
            "cargo",
            "run",
            "--release",
            "--locked",
            "--offline",
            "--quiet",
            "--manifest-path",
            str(HERE / "blob/Cargo.toml"),
            "--",
            ciphertext.hex(),
            *args,
        ],
        **kwargs
    )


def framed_blob(payload):
    framed = (b"\0" + len(payload).to_bytes(8, "big")).ljust(32, b"\0")
    framed += b"".join(b"\0" + payload[i : i + 31] for i in range(0, len(payload), 31))
    return framed.ljust(BLOB_GAS, b"\0")


def verify_blob(
    receipt, tx, fixture, fork, opening_ephemeral_pub_key, blob_ephemeral_pub_key
):
    if (
        evm.quantity(receipt["type"]) != 3
        or evm.quantity(receipt["blobGasUsed"]) != BLOB_GAS
        or tx["blockHash"] != receipt["blockHash"]
        or tx["hash"] != receipt["transactionHash"]
    ):
        raise ValueError("blob receipt and transaction inclusion differ")
    if tx["blobVersionedHashes"] != [fixture["versioned_hash"]] or tx[
        "commitments"
    ] != [fixture["commitment"]]:
        raise ValueError("blob commitment differs from the Rust fixture")
    expected = "0x" + framed_blob(bytes.fromhex(fixture["payload"])).hex()
    if tx["blobs"] != [expected]:
        raise ValueError("Cast blob encoding differs from the protocol fixture")
    if len(blob_ephemeral_pub_key) != 67 or blob_ephemeral_pub_key[33:65] != bytes.fromhex(
        fixture["versioned_hash"].removeprefix("0x")
    ):
        raise ValueError("announcement does not name the transaction's blob")
    ciphertext = opening_ephemeral_pub_key[33:]
    index = int.from_bytes(blob_ephemeral_pub_key[65:67], "big")
    body = bytes.fromhex(tx["blobs"][0].removeprefix("0x"))
    fields = (len(ciphertext) + 30) // 31
    recovered = b"".join(
        body[i * 32 + 1 : i * 32 + 32] for i in range(index, index + fields)
    )[: len(ciphertext)]
    if blob_ephemeral_pub_key[:33] + recovered != opening_ephemeral_pub_key:
        raise ValueError("blob announcement does not recover the original opening")
    if fork == "prague":
        if tx["proofs"] != [fixture["proof"]]:
            raise ValueError("legacy blob proof differs from the Rust fixture")
    else:
        result = json.loads(
            blob_command(
                ciphertext,
                "--verify-cells",
                input=json.dumps(
                    dict(commitment=fixture["commitment"], cell_proofs=tx["cellProofs"])
                ),
            )
        )
        if result != dict(verified_cell_proofs=128):
            raise ValueError("unexpected cell proof verification result")


def measure(fork):
    context = Context()
    opening, memo = context.fixture.opening, context.fixture.memo
    ciphertext = opening.ephemeral_pub_key[33:]
    public = json.loads(blob_command(ciphertext))
    blob_payment = replace(
        opening,
        ephemeral_pub_key=opening.ephemeral_pub_key[:33]
        + bytes.fromhex(public["versioned_hash"].removeprefix("0x"))
        + (1).to_bytes(2, "big"),
    )
    receipts, rows = {}, {}
    # The shared Anvil context owns startup and teardown. Override its fork only
    # for this single-threaded collector; the original gas collectors are unchanged.
    with patch.object(
        evm, "HARDFORK", fork
    ), evm.Anvil() as node, tempfile.TemporaryDirectory() as directory:
        erc5564.install_announcer(node.url)
        info = evm.rpc(node.url, "anvil_nodeInfo", [])
        chain_id = evm.quantity(evm.rpc(node.url, "eth_chainId", []))
        if info["hardFork"].lower() != fork:
            raise ValueError("wrong local hardfork")
        path = Path(directory) / "payload"
        path.write_bytes(bytes.fromhex(public["payload"]))
        original_send = erc5564.send

        def send_blob(url, key, *args):
            flags = ["--blob"] + (["--eip4844"] if fork == "prague" else [])
            return original_send(url, key, *args, *flags, "--path", str(path))

        for name, payment in (
            ("opening", opening),
            ("memo", memo),
            ("blob", blob_payment),
        ):
            with patch.object(
                erc5564, "send", send_blob if name == "blob" else original_send
            ):
                receipt, calldata = erc5564.send_announcement(
                    node.url,
                    payment.scheme_id,
                    "0x" + payment.stealth_address.hex(),
                    "0x" + payment.ephemeral_pub_key.hex(),
                    "0x" + payment.metadata.hex(),
                )
            raw = bytes.fromhex(calldata.removeprefix("0x"))
            receipts[name] = receipt
            rows[name] = dict(
                execution_gas=evm.gas_used(receipt),
                calldata_bytes=len(raw),
                zero_bytes=raw.count(0),
                blob_gas=evm.quantity(receipt.get("blobGasUsed", 0)),
            )
            if name == "blob":
                tx = evm.rpc(
                    node.url, "eth_getTransactionByHash", [receipt["transactionHash"]]
                )
                verify_blob(
                    receipt,
                    tx,
                    public,
                    fork,
                    opening.ephemeral_pub_key,
                    payment.ephemeral_pub_key,
                )
                rows[name]["node_blob_gas_price_wei"] = evm.quantity(
                    receipt["blobGasPrice"]
                )
    return dict(
        benchmark="announcement",
        network="local_anvil",
        fork=fork,
        chain_id=chain_id,
        node=info,
        fixture_sha256=context.fixture.sha256,
        announcer_sha256=erc5564.ANNOUNCER_SHA256,
        transactions=rows,
        receipts=receipts,
        sidecar={k: public[k] for k in ("commitment", "proof", "versioned_hash")},
        tools={
            name: evm.run([name, "--version"]).strip() for name in ("anvil", "cast")
        },
    )
