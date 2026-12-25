import contextlib
import io
import unittest

import bench
from measure_blob import framed_blob, verify_blob


class HarnessTests(unittest.TestCase):
    def test_scanner_options_and_removed_research_modes(self):
        self.assertEqual(
            bench.arguments(["scan"]).scanners, ["fresh", "reference", "indexed"]
        )
        for args in (
            ["simulate"],
            ["scan", "--scanners", "B20"],
            ["scan", "--relationships", "0"],
            ["scan", "--adoption", "50"],
        ):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(
                SystemExit
            ):
                bench.arguments(args)

    def test_blob_reference_recovers_the_opening_from_the_cast_frame(self):
        ciphertext = bytes(i % 256 for i in range(1568))
        payload = ciphertext + bytes(13)
        body = framed_blob(payload)
        self.assertEqual(len(body), 131072)
        self.assertEqual(int.from_bytes(body[1:9], "big"), 1581)
        self.assertTrue(all(body[32 * i] == 0 for i in range(4096)))
        recovered = b"".join(body[i * 32 + 1 : i * 32 + 32] for i in range(1, 52))
        self.assertEqual(recovered, payload)
        self.assertEqual(body[52 * 32 :], bytes(131072 - 52 * 32))

        fixture = dict(
            payload=payload.hex(),
            versioned_hash="0x" + "01" * 32,
            commitment="commitment",
            proof="proof",
        )
        receipt = dict(
            type="0x3", blobGasUsed=hex(131072), blockHash="block", transactionHash="tx"
        )
        tx = dict(
            blockHash="block",
            hash="tx",
            blobVersionedHashes=[fixture["versioned_hash"]],
            commitments=[fixture["commitment"]],
            blobs=["0x" + body.hex()],
            proofs=[fixture["proof"]],
        )
        opening = bytes(33) + ciphertext
        prefix = opening[:33] + bytes.fromhex(fixture["versioned_hash"][2:])
        verify_blob(receipt, tx, fixture, "prague", opening, prefix + b"\0\x01")
        for index in (0, 2, 4046):
            with self.subTest(index=index), self.assertRaisesRegex(
                ValueError, "does not recover"
            ):
                verify_blob(
                    receipt,
                    tx,
                    fixture,
                    "prague",
                    opening,
                    prefix + index.to_bytes(2, "big"),
                )
        for reference in (prefix[:-1] + b"\x02\0\x01", prefix + b"\0\x01\0"):
            with self.subTest(reference=reference), self.assertRaisesRegex(
                ValueError, "does not name"
            ):
                verify_blob(receipt, tx, fixture, "prague", opening, reference)

    def test_blob_binding_rejects_a_transaction_from_another_block(self):
        receipt = dict(
            type="0x3", blobGasUsed=hex(131072), blockHash="a", transactionHash="tx"
        )
        tx = dict(blockHash="b", hash="tx")
        with self.assertRaisesRegex(ValueError, "inclusion differ"):
            verify_blob(receipt, tx, {}, "prague", bytes(), bytes())


if __name__ == "__main__":
    unittest.main()
