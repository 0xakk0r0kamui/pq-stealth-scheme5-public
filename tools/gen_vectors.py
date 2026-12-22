"""Emit the tier-2 conformance vectors. Imports nothing from the implementation.

    gen_vectors.py [--out vectors] [root]

Exit 0 if every row in every supported plan section is emitted, 1 on a coverage or content
failure, and 2 on a usage error.

A fixture derived from the code it validates tests only self-consistency. So this generator
imports `tools/vecprim.py`, arithmetic written from the standards, and the vendored NIST ACVP
file, and nothing from `crates/`.

The row list is read off `vectors/PLAN.md`, not written here. A generator with its own list of
ids could emit a set that disagrees with the plan and still report success, and the plan is
what a reader reads.

ML-KEM values come from NIST ACVP `(d, z) -> ek` and `(ek, m) -> (c, k)` tuples rather than from
an ML-KEM library, so the tree holds no second, unreviewed KEM. ACVP's keyGen and encapsulation
cases use different keys, so the vectors use only combinations the published tuples support.
The generator fails if the plan names a row it cannot build; it never emits placeholders.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import vecprim as vp  # noqa: E402

PLAN = Path("vectors/PLAN.md")
TIER1 = Path("vectors/tier1/ml-kem-1024-acvp.json")

# ML-KEM-1024's lengths, from FIPS 203 with k = 4, du = 11, dv = 5: ek = 384k + 32 and
# ct = 32(du*k + dv). The expanded dk is dk_pke(384k) || ek || H(ek)(32) || z(32), which is
# where V5-14 and V5-15 read ek from. `tools/derive_sizes.py` checks the same formulas.
MLKEM_K = 4
EK_BYTES = 384 * MLKEM_K + 32
CT_BYTES = 32 * (11 * MLKEM_K + 5)
DK_PKE_BYTES = 384 * MLKEM_K
EK_IN_DK = slice(DK_PKE_BYTES, DK_PKE_BYTES + EK_BYTES)
H_EK_IN_DK = slice(DK_PKE_BYTES + EK_BYTES, DK_PKE_BYTES + EK_BYTES + 32)
EK_SOURCE = (f"dk[{EK_IN_DK.start}:{EK_IN_DK.stop}] per FIPS 203's expanded key layout, "
             f"checked against the H(ek) at dk[{H_EK_IN_DK.start}:{H_EK_IN_DK.stop}]")

# The plan groups this generator builds, in emission order. Every invocation builds all of
# them: there is no partial run, which is what lets the manifest be REPLACED rather than
# merged below. `main` compares this set with the plan directly.
#
# One group per file. Section1 is common to every schemeId; Section2 and Section3 belong to
# ERC-WWWW (schemeId 5: memos, and the counter secret and window); Section4 to ERC-KKKK (the
# options entry and a channel from a schemeId 3 payment); Section5 to ERC-BBBB (the blob
# form). The V5 ids are shared across Sections 2 to 4, so an id names one row
# whichever file it ships in; the blob rows' ids start VB.
GROUPS = ("1", "2", "3", "4", "5")

GROUP = re.compile(r"^## (?:\d+[a-z]?)\.\s*Section([\d.]+)")
ROW = re.compile(r"^\|\s*(V[0-9A-Z]+-\d+[a-z]?)\s*\|")

# Withdrawn and reserved rows: a row whose claim cell is struck through or says "no vector --
# deliberately" is not a fixture. A reader still sees it, and the generator neither emits it,
# which would make a requirement the plan does not make, nor reports it missing, which would
# demand a fixture for one. The self-test exercises both patterns.
#
# WITHDRAWN_CELL is case-sensitive and claim-cell-scoped on purpose: a live row's failure
# column may legitimately say "the withdrawn rule", and matching case-insensitively anywhere
# in the row read such a vector as withdrawn.
EMPTY_CELL = re.compile(r"no vector\s*[-—–]{1,2}\s*deliberately", re.I)
WITHDRAWN_CELL = re.compile(r"WITHDRAWN|~~")

# Inline code spans are blanked before the split, so a pipe inside backticks cannot shift
# every cell to its right: the plan escapes literal pipes as `\|` inside code spans, and a
# raw split reads each one as a cell boundary.
CODE_SPAN = re.compile(r"`[^`]*`")


def claim_cell(line: str) -> str:
    """The second cell of a vector row, or "" if the row is malformed."""
    cells = CODE_SPAN.sub("", line).split("|")
    return cells[2].strip() if len(cells) > 2 else ""

# Read off ERC-WWWW Section 3 and ERC-KKKK Section 4 rather than remembered: a remembered
# separator that appears nowhere in the specification would derive every V5 row under the
# wrong constant.
DS_CHANNEL = b"pq-stealth/pairwise/v1"
DS_CHAIN = b"pq-stealth/pairwise-chain/v1"
DS_PAYMENT = b"pq-stealth/pairwise-payment/v1"
# ERC-BBBB Section 3: an EIP-4844 blob, and a ciphertext 31 bytes per field element.
FIELD_ELEMENTS_PER_BLOB = 4096
BYTES_PER_FIELD_ELEMENT = 32
BYTES_PER_BLOB = FIELD_ELEMENTS_PER_BLOB * BYTES_PER_FIELD_ELEMENT
PAYLOAD_BYTES_PER_FIELD_ELEMENT = 31
BLS_MODULUS = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
VERSIONED_HASH_VERSION_KZG = 0x01
BLOB_FORM_BYTES = 33 + 32 + 2
# ERC-KKKK and ERC-BBBB Section 2: the options entry's two bits.
OPTION_CHANNEL, OPTION_BLOB = 0x01, 0x02
COUNTER_BYTES = 16
# ERC-8441's schemeId 3 separator: the opening's payment secret (ERC-KKKK Section 4), V5-13 to
# V5-16.
DS_HYBRID_ERC8441 = b"pq-stealth/hybrid-payment/v1"
# Why a row is `provisional`, stated once for every such row. A constant is agreed when
# independent implementations outside this repository produce it. These rows have this
# repository's implementation and a re-derivation from its specification, both inside the
# repository, so the constant is a proposal.
# The recipient of V5-14, V5-15 and V5-16, whose KEM key is an ACVP decapsulation case's. ACVP
# gives that key only expanded, with no (d, z) behind it, so it cannot be an ERC-KKKK Section 3
# tracking key; the rows give ss_pq so that an implementation holding seeds can start there.
# Names NIST's file, not a local copy, so a row read on its own says where `dk` is.
ACVP_DK = "the expanded dk of NIST ACVP ML-KEM-encapDecap-FIPS203, decapsulation tcId {tc}"
RECIPIENT_EXPANDED = ("V5-10's viewing key with the KEM key of ACVP decapsulation tcId {tc}. "
                      "ACVP gives that key only in expanded form, so an implementation that "
                      "holds keys as (d, z) seeds starts from the ss_pq given here")
PROVISIONAL_WHY = ("no implementation outside this repository has adopted it: this repository's "
                   "implementation and an independent re-derivation from the specification "
                   "alone agree on these bytes, so the constant is a proposal")
def plan_rows(root: Path) -> dict[str, list[tuple[str, str]]]:
    """{group: [(row id, claim cell), ...]} read off the plan, in document order.

    The claim cell rides along so the caller can classify the row: a struck-through claim
    (WITHDRAWN, SUPERSEDED) or a "no vector -- deliberately" reservation is a row a reader
    should still see and a generator must neither emit nor report missing.
    """
    out: dict[str, list[tuple[str, str]]] = {}
    cur: str | None = None
    for ln in (root / PLAN).read_text(encoding="utf-8").split("\n"):
        m = GROUP.match(ln)
        if m:
            cur = m.group(1)
            out.setdefault(cur, [])
            continue
        m = ROW.match(ln)
        if m and cur:
            out[cur].append((m.group(1), claim_cell(ln)))
    return out


def repeated_ids(rows: dict[str, list[tuple[str, str]]]) -> list[str]:
    """Ids that appear more than once in the same plan section."""
    out: list[str] = []
    for group, items in rows.items():
        counts: dict[str, int] = {}
        for rid, _cell in items:
            counts[rid] = counts.get(rid, 0) + 1
        for rid, n in sorted(counts.items()):
            if n > 1:
                out.append(f"Section{group} {rid} ({n} times)")
    return out


def ids_in_several_sections(rows: dict[str, list[tuple[str, str]]]) -> list[str]:
    """Ids that the plan lists in more than one section.

    The V5 ids are shared by three files, so one id in two of them would ship two rows under
    one name, and a reader citing it could be reading either.
    """
    where: dict[str, list[str]] = {}
    for group, items in rows.items():
        for rid in dict.fromkeys(rid for rid, _cell in items):
            where.setdefault(rid, []).append(f"Section{group}")
    return [f"{rid} ({', '.join(groups)})" for rid, groups in sorted(where.items())
            if len(groups) > 1]


def not_a_fixture(cell: str) -> bool:
    """Whether a plan row's claim cell marks it withdrawn or reserved."""
    return bool(EMPTY_CELL.search(cell) or WITHDRAWN_CELL.search(cell))


def tier1(root: Path) -> dict:
    return json.loads((root / TIER1).read_text(encoding="utf-8"))


def hx(b: bytes) -> str:
    return b.hex()


def resized(b: bytes, n: int) -> bytes:
    """`b` cut to `n` bytes, or padded to them with 0x11: how V5-05 makes its malformed fields."""
    return b[:n] + b"\x11" * (n - len(b))


# --------------------------------------------------------------------------------------
# Section1 -- common to every schemeId. No KEM, no curve beyond the group order.
# --------------------------------------------------------------------------------------

def group_1() -> dict[str, dict]:
    v: dict[str, dict] = {}
    ss = bytes(range(32))
    base, scalar = vp.h_of_ss(ss)
    v["V1-01"] = {
        "claim": "H(ss) = SHA256(DS_offset || ss), range-checked",
        "given": {"ss": hx(ss)},
        "expect": {"base": hx(base), "offset": f"{scalar:064x}"},
    }

    # V1-02 pins BIG-ENDIAN. The `wrong` column is the whole point: a little-endian read gives
    # a different scalar, a different address, and funds nobody can spend. So the vector states
    # the wrong answer too, computed the wrong way on purpose.
    be = vp.offset_scalar(base)
    le = int.from_bytes(base, "little") % vp.N
    v["V1-02"] = {
        "claim": "every digest is big-endian",
        "given": {"ss": hx(ss), "base": hx(base)},
        "expect": {"offset_big_endian": f"{be:064x}"},
        "wrong": {"offset_little_endian": f"{le:064x}",
                  "note": "a different scalar, therefore a different address, therefore funds "
                          "the recipient cannot spend. Silent and total"},
    }

    # V1-03 and V1-04 are the two ways out of range. Neither is reachable from a findable `ss`,
    # so `base` is supplied directly; the outcome is a failure, after which the sender draws
    # new randomness.
    zero = bytes(32)
    v["V1-03"] = {
        "claim": "the range check MUST reject base = 0",
        "given": {"base": hx(zero)},
        "expect": {"outcome": "fail"},
        "wrong": {"offset": f"{0:064x}",
                  "note": "no range check: offset 0 makes the stealth address the address of "
                          "spending_pk itself, which links the payment to the registered key"},
    }

    nb = vp.N.to_bytes(32, "big")
    v["V1-04"] = {
        "claim": "the range check MUST reject base = n",
        "given": {"base": hx(nb)},
        "expect": {"outcome": "fail"},
        "wrong": {"offset_reduced_mod_n": f"{vp.N % vp.N:064x}",
                  "note": "reducing mod n instead of failing, which some libraries do silently "
                          "and which gives offset 0"},
    }

    n1 = (vp.N - 1).to_bytes(32, "big")
    v["V1-05"] = {
        "claim": "base = n - 1 is valid",
        "given": {"base": hx(n1)},
        "expect": {"offset": f"{vp.offset_scalar(n1):064x}"},
        "wrong": {"note": "rejected: an off-by-one in the bound loses a legitimate payment"},
    }

    tag = vp.view_tag(ss)
    v["V1-07"] = {
        "claim": "view_tag = SHA256(DS_viewtag || ss)[0]",
        "given": {"ss": hx(ss)},
        "expect": {"view_tag": hx(tag), "view_tag_bytes": vp.VIEW_TAG_BYTES},
        "wrong": {
            "superseded_eight_byte_width":
                hx(hashlib.sha256(vp.DS_VIEWTAG + ss).digest()[:8]),
            "trailing_byte_of_own_digest":
                hx(hashlib.sha256(vp.DS_VIEWTAG + ss).digest()[31:]),
            "leading_byte_of_H_ss": hx(base[:1]),
            "note": "an eight-byte tag is what a design that matches on the tag alone "
                    "needs; here the announced stealthAddress decides (Section 5) and the "
                    "tag is a one-byte prefilter, as ERC-5564 lays it out. An implementation "
                    "carrying the wider tag matches nothing",
        },
    }
    return v
def u128be(i: int) -> bytes:
    return i.to_bytes(COUNTER_BYTES, "big")


def channel_key(ss_ec: bytes, ss_pq: bytes, epk: bytes, ct: bytes, vpk: bytes, ek: bytes,
                ds: bytes = DS_CHANNEL) -> bytes:
    """ERC-KKKK Section 4's combiner, under the channel separator unless told otherwise."""
    return hashlib.sha3_256(ds + ss_ec + ss_pq + epk + ct + vpk + ek).digest()


def chain_key(c: bytes, counter: int, at: int = 0) -> bytes:
    """ERC-WWWW Section 3: c_counter, walked from the chain key `c` held at counter `at`.

    c_0 = k_pairwise and c_i = SHA256(DS_chain || c_(i-1) || u128be(i)).
    """
    assert counter >= at
    for i in range(at + 1, counter + 1):
        c = hashlib.sha256(DS_CHAIN + c + u128be(i)).digest()
    return c


def secret_of_chain_key(c_i: bytes, counter: int) -> bytes:
    """ERC-WWWW Section 3: ss_i = SHA256(DS_payment || c_i || u128be(i))."""
    return hashlib.sha256(DS_PAYMENT + c_i + u128be(counter)).digest()


def payment_secret(k: bytes, counter: int, at: int = 0) -> bytes:
    """ss_counter, from the chain key `k` held at counter `at` (k_pairwise when `at` is 0)."""
    return secret_of_chain_key(chain_key(k, counter, at), counter)


def payment(k: bytes, counter: int, spending_pt, at: int = 0) -> tuple[bytes, bytes, bytes]:
    """(ss_i, view_tag, address) of the memo at `counter`, from the chain key `k` at `at`."""
    ss_i = payment_secret(k, counter, at)
    stealth = vp.add(spending_pt, vp.mul(vp.h_of_ss(ss_i)[1]))
    return ss_i, vp.view_tag(ss_i), vp.address_of(stealth)


def window_outcomes(k: bytes, spending_pt, lookahead: int, counters: list[int],
                    lies: frozenset[int] = frozenset(), start: int = 1) -> list[str]:
    """ERC-WWWW Section 5's window, run over memos at `counters`, written from the prose.

    The memos are the sender's, on the channel of key `k`. A scanner keeps the highest matched
    counter h and the counters it has matched in (h - L, h], and holds only the chain key of
    counter `start`, with h = start - 1 and every counter below `start` matched: `start` = 1
    is a channel just opened (Section 6), and a later `start` a channel handed over there. A
    memo matches at counter c if h - L < c <= h + L, c is not matched, the view tag of ss_c
    equals metadata[0] and the address of ss_c equals stealthAddress.
    """
    held = chain_key(k, start)
    high = start - 1
    matched = set(range(max(0, high - lookahead + 1), high + 1))
    out = []
    for idx, c in enumerate(counters):
        _, tag, addr = payment(k, c, spending_pt)
        announced = addr if idx not in lies else bytes(20)
        hit = None
        for cand in range(max(1, high - lookahead + 1), high + lookahead + 1):
            if cand in matched:
                continue
            # Every candidate is at or above `start`: the counters below it are matched.
            _, t2, a2 = payment(held, cand, spending_pt, start)
            if t2 == tag and a2 == announced:
                hit = cand
                break
        if hit is None:
            out.append("skip")
            continue
        matched.add(hit)
        high = max(high, hit)
        matched = {m for m in matched if m > high - lookahead}
        out.append(f"match at counter {hit}")
    return out


def address_of_ss(spending_pt, ss: bytes) -> bytes:
    """ERC-WWWW Section 1: the address of spending_pk + H(ss)*G."""
    return vp.address_of(vp.add(spending_pt, vp.mul(vp.h_of_ss(ss)[1])))


def erc8441_payment(ss_ec: bytes, ss_pq: bytes, epk: bytes, ct: bytes, vpk: bytes, ek: bytes,
                    spending_pt) -> tuple[bytes, bytes, bytes]:
    """ERC-KKKK Section 4: (ss_3, view_tag, address) of ERC-8441's payment from these inputs."""
    ss3 = channel_key(ss_ec, ss_pq, epk, ct, vpk, ek, DS_HYBRID_ERC8441)
    return ss3, vp.view_tag(ss3), address_of_ss(spending_pt, ss3)


def is_point(b: bytes) -> bool:
    try:
        vp.decode_compressed(b)
    except ValueError:
        return False
    return True


def field_elements_per_ct() -> int:
    """ERC-BBBB Section 3: ceil(1568 / 31) = 51."""
    return -(-CT_BYTES // PAYLOAD_BYTES_PER_FIELD_ELEMENT)


def max_index() -> int:
    """ERC-BBBB Section 3: the last field element a ciphertext can start at."""
    return FIELD_ELEMENTS_PER_BLOB - field_elements_per_ct()


def place(blob: bytearray, index: int, ct: bytes) -> None:
    """ERC-BBBB Section 3, the sender: ct from field element `index`, 31 bytes into bytes 1 to
    31 of each, byte 0 zero, and the bytes after ct zero."""
    assert len(blob) == BYTES_PER_BLOB and len(ct) == CT_BYTES and 0 <= index <= max_index()
    for j in range(field_elements_per_ct()):
        chunk = ct[PAYLOAD_BYTES_PER_FIELD_ELEMENT * j:PAYLOAD_BYTES_PER_FIELD_ELEMENT * (j + 1)]
        fe = b"\x00" + chunk.ljust(PAYLOAD_BYTES_PER_FIELD_ELEMENT, b"\x00")
        at = BYTES_PER_FIELD_ELEMENT * (index + j)
        blob[at:at + BYTES_PER_FIELD_ELEMENT] = fe


def ct_at(blob: bytes, index: int) -> bytes:
    """ERC-BBBB Section 3, the scanner: bytes 1 to 31 of field elements index .. index + 50,
    concatenated, cut to 1568 bytes. Byte 0 and the bytes after ct are ignored."""
    assert len(blob) == BYTES_PER_BLOB and 0 <= index <= max_index()
    payload = b"".join(blob[BYTES_PER_FIELD_ELEMENT * (index + j) + 1:
                            BYTES_PER_FIELD_ELEMENT * (index + j + 1)]
                       for j in range(field_elements_per_ct()))
    return payload[:CT_BYTES]


def blob_form_of(scheme_id: int, ephemeral_pub_key: bytes, metadata: bytes) -> dict:
    """ERC-BBBB Sections 4 and 8, from the prose: which form a schemeId 3 announcement is.

    The calldata form is ERC-8441's 1601-byte epk || ct. The blob form is 67 bytes,
    epk || versioned_hash || u16be(index), with a valid compressed epk, a version byte of 0x01
    and an index of at most 4045. Each needs metadata[0]. Anything else, and anything under
    another schemeId, is a skip."""
    if scheme_id != 3 or len(metadata) < 1:
        return {"form": "skip"}
    e = ephemeral_pub_key
    if len(e) == 33 + CT_BYTES and is_point(e[:33]):
        return {"form": "calldata form"}
    if len(e) == BLOB_FORM_BYTES and is_point(e[:33]) and e[33] == VERSIONED_HASH_VERSION_KZG:
        index = int.from_bytes(e[65:67], "big")
        if index <= max_index():
            return {"form": "blob form", "index": index}
    return {"form": "skip"}


def options_read(entry: bytes) -> dict:
    """ERC-KKKK and ERC-BBBB Section 2, from the prose: what a schemeId 5 registry entry opts
    into. One byte is read bit by bit, bits other than 0 and 1 ignored; any other length opts
    into nothing."""
    if len(entry) != 1:
        return {"channel": False, "blob": False}
    return {"channel": bool(entry[0] & OPTION_CHANNEL), "blob": bool(entry[0] & OPTION_BLOB)}


def options_entry(options: dict) -> bytes | None:
    """ERC-KKKK and ERC-BBBB Section 2, from the prose: the entry a registrant writes, or None
    when it opts into nothing, which is not registered."""
    byte = (OPTION_CHANNEL if options["channel"] else 0) | (OPTION_BLOB if options["blob"] else 0)
    return bytes([byte]) if byte else None


def channel_rows(t1: dict) -> dict[str, dict]:
    """Every row of Sections 2 to 5: each starts from V5-12's key, V5-14's opening or
    V5-10's meta-address."""
    v: dict[str, dict] = {}
    en = t1["encapsulation"][0]
    ek = bytes.fromhex(en["ek"])
    ct = bytes.fromhex(en["c"])
    ss_pq = bytes.fromhex(en["k"])

    esk = int.from_bytes(bytes([0x22]) * 32, "big")
    epk_pt = vp.mul(esk)
    epk = vp.encode_compressed(epk_pt)
    v_seed = int.from_bytes(bytes([0x53]) * 32, "big")
    viewing_pk_ec = vp.encode_compressed(vp.mul(v_seed))

    # ss_ec is the x-coordinate ALONE. V5-12 names the 33-byte compressed form as a wrong
    # answer.
    shared_pt = vp.mul(esk, vp.decode_compressed(viewing_pk_ec))
    ss_ec = shared_pt[0].to_bytes(32, "big")

    # V5-10's recipient, built first so every row can state its inputs in full: spending 0x51..,
    # viewing 0x53.., and the (d, z) of the second ACVP keyGen case, so its ek is NIST's.
    # ERC-8441's own vectors use spending 0x11.., viewing 0x33.. and the first keyGen case.
    spending_seed = bytes([0x51]) * 32
    kg = t1["keygen"][1]
    kem_seed = bytes.fromhex(kg["d"]) + bytes.fromhex(kg["z"])
    v_ec_seed = bytes([0x53]) * 32
    assert vp.encode_compressed(vp.mul(int.from_bytes(v_ec_seed, "big"))) == viewing_pk_ec
    delegated = v_ec_seed + kem_seed
    assert spending_seed not in (delegated[0:32], delegated[32:64], delegated[64:96]), \
        "ERC-8441's component check would reject this fixture's own keygen seed"
    keygen_seed = spending_seed + delegated
    spending_pk = vp.encode_compressed(vp.mul(int.from_bytes(spending_seed, "big")))
    spending_pt = vp.decode_compressed(spending_pk)
    meta = spending_pk + viewing_pk_ec + bytes.fromhex(kg["ek"])
    assert len(ek) == EK_BYTES and len(ct) == CT_BYTES and len(meta) == 66 + EK_BYTES

    ikm = ss_ec + ss_pq + epk + ct + viewing_pk_ec + ek
    k = hashlib.sha3_256(DS_CHANNEL + ikm).digest()
    assert k == channel_key(ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek)

    # ----------------------------------------------------------------------------------
    # V5-01..V5-08 -- schemeId 5 memos (ERC-WWWW Sections 1 to 5), from V5-12's key. No KEM
    # below this: any 32-byte key would do, and V5-12's is used so every row shares one.
    # ----------------------------------------------------------------------------------
    counters = (1, 2, 3)
    chain_keys = {str(i): hx(chain_key(k, i)) for i in counters}
    secrets = {str(i): hx(payment_secret(k, i)) for i in counters}
    # A chain key held at counter 2^64, e.g. by a delegate: any 32 bytes do, and nobody walks
    # 2^64 steps from k_pairwise to reach it. The 16-byte counter is what is pinned here.
    big = 2**64
    c_big = bytes([0x5c]) * 32
    ss_big = secret_of_chain_key(c_big, big)
    c_1 = chain_key(k, 1)

    def wrong_ss_1(counter_bytes: bytes, appended: bool = False) -> str:
        if appended:
            c = hashlib.sha256(k + counter_bytes + DS_CHAIN).digest()
            return hx(hashlib.sha256(c + counter_bytes + DS_PAYMENT).digest())
        c = hashlib.sha256(DS_CHAIN + k + counter_bytes).digest()
        return hx(hashlib.sha256(DS_PAYMENT + c + counter_bytes).digest())

    v["V5-01"] = {"claim": "c_0 = k_pairwise, c_i = SHA256(\"pq-stealth/pairwise-chain/v1\" "
                           "|| c_(i-1) || u128be(i)) and ss_i = "
                           "SHA256(\"pq-stealth/pairwise-payment/v1\" || c_i || u128be(i)), "
                           "the counter 16 bytes big-endian",
                  "given": {"k_pairwise": hx(k), "k_pairwise_from": "V5-12",
                            "counters": [str(i) for i in counters],
                            "resume": {"counter": str(big), "chain_key": hx(c_big),
                                       "chain_key_is": "a chain key held at counter 2^64, "
                                                       "e.g. by a delegate. Any 32 bytes "
                                                       "do"},
                            "counters_are": "decimal strings, because 2^64 is past the "
                                            "integers most JSON parsers read exactly"},
                  "expect": {"chain_key_by_counter": chain_keys,
                             "ss_by_counter": secrets,
                             "view_tag_by_counter": {i: hx(vp.view_tag(bytes.fromhex(s)))
                                                     for i, s in secrets.items()},
                             "resume": {"ss": hx(ss_big), "view_tag": hx(vp.view_tag(ss_big)),
                                        "next_chain_key": hx(chain_key(c_big, big + 1, big))}},
                  "wrong": {
                      "ss_from_k_pairwise": hx(secret_of_chain_key(k, 1)),
                      "ss_is_chain_key": hx(c_1),
                      "counter_8_bytes": wrong_ss_1((1).to_bytes(8, "big")),
                      "counter_little_endian": wrong_ss_1((1).to_bytes(16, "little")),
                      "separator_appended": wrong_ss_1(u128be(1), appended=True),
                      "note": "each for counter 1, and each a different payment secret. "
                              "Taking ss_i from k_pairwise is the chain left out, so anyone "
                              "holding the channel's state holds every earlier payment; "
                              "using c_i itself as ss_i publishes, through the address, a "
                              "value that derives every later chain key. The counter is "
                              "never published, so sender and scanner must encode it the "
                              "same way or every memo is lost. Counter 2^64 does not fit in "
                              "8 bytes"}}

    ss_1, tag1, addr1 = payment(k, 1, spending_pt)
    _, tag0, addr0 = payment(k, 0, spending_pt)
    memos = []
    for i in (1, 2, 3):
        _, t, a = payment(k, i, spending_pt)
        memos.append({"counter": i, "stealthAddress": hx(a), "ephemeralPubKey": "",
                      "metadata": hx(t)})
    v["V5-02"] = {"claim": "a memo is stealthAddress, an empty ephemeralPubKey and the view "
                           "tag, and memos start at counter 1",
                  "given": {"k_pairwise": hx(k), "spending_pk": hx(spending_pk),
                            "inputs_are": "V5-12's channel key and V5-10's spending_pk"},
                  "expect": {"memos": memos, "payload_bytes": 1},
                  "wrong": {"memo_at_counter_0": {"stealthAddress": hx(addr0),
                                                  "metadata": hx(tag0)},
                            "counter_on_the_wire": hx(tag1) + hx(u128be(1)),
                            "note": "starting memos at counter 0, which no scanner tries: a "
                                    "key that came from a payment already has that payment, "
                                    "and counter 0 is never a memo. Or publishing the "
                                    "counter, which tells every observer each payment's index "
                                    "and a channel's age"}}

    h1 = vp.h_of_ss(ss_1)[1]
    stealth_pt = vp.add(spending_pt, vp.mul(h1))
    assert vp.address_of(stealth_pt) == addr1
    spending_k = int.from_bytes(spending_seed, "big")
    stealth_sk = (spending_k + h1) % vp.N
    assert vp.mul(stealth_sk) == stealth_pt
    near_n = vp.N - 1
    near_sk = (near_n + h1) % vp.N
    near_pt = vp.add(vp.mul(near_n), vp.mul(h1))
    assert vp.mul(near_sk) == near_pt
    assert near_n + h1 >= vp.N, "the near-n case must actually need the reduction"
    v["V5-03"] = {"claim": "stealth_pk = spending_pk + H(ss_i)*G and stealth_sk = (spending_sk "
                           "+ H(ss_i)) mod n, and the two are one key pair",
                  "given": {"ss_1": hx(ss_1), "ss_1_from": "V5-01",
                            "spending_sk": hx(spending_seed),
                            "spending_pk": hx(spending_pk),
                            "spending_sk_near_n": f"{near_n:064x}"},
                  "expect": {"H_ss_1": f"{h1:064x}",
                             "stealth_pk": hx(vp.encode_compressed(stealth_pt)),
                             "stealth_sk": f"{stealth_sk:064x}",
                             "address": hx(addr1),
                             "near_n": {"stealth_pk": hx(vp.encode_compressed(near_pt)),
                                        "stealth_sk": f"{near_sk:064x}"}},
                  "wrong": {
                      "multiplicative_stealth_pk": hx(vp.encode_compressed(
                          vp.mul(h1, spending_pt))),
                      "k_pairwise_as_ss": hx(vp.encode_compressed(vp.add(
                          spending_pt, vp.mul(vp.h_of_ss(k)[1])))),
                      "near_n_reduced_mod_2_256": f"{(near_n + h1) % 2**256:064x}",
                      "note": "the tweak is additive, as in ERC-5564; hashing the channel key "
                              "itself instead of ss_1 gives one address for the whole channel; "
                              "and with spending_sk = n - 1 the sum passes n, so reducing it "
                              "mod 2^256 gives the key of a different address"}}

    uncompressed = vp.encode_uncompressed(stealth_pt)
    v["V5-04"] = {"claim": "address = keccak256(uncompressed(stealth_pk) without its 0x04 "
                           "prefix)[12..32]",
                  "given": {"stealth_pk_compressed": hx(vp.encode_compressed(stealth_pt)),
                            "stealth_pk_uncompressed": hx(uncompressed),
                            "stealth_pk_from": {"row": "V5-03",
                                                "spending_pk": hx(spending_pk),
                                                "ss_1": hx(ss_1)}},
                  "expect": {"address": hx(addr1), "eip55": vp.eip55(addr1)},
                  "wrong": {"keccak_of_compressed": hx(
                                vp.keccak256(vp.encode_compressed(stealth_pt))[12:32]),
                            "keccak_with_0x04_prefix": hx(vp.keccak256(uncompressed)[12:32]),
                            "first_20_bytes_not_last_20": hx(
                                vp.keccak256(uncompressed[1:])[0:20]),
                            "note": "each is 20 well-formed bytes and each is a different "
                                    "address nobody holds a key for"}}

    n_open = 33 + CT_BYTES
    lengths = (0, 1, 33, n_open)
    v["V5-05"] = {"claim": "under schemeId 5 a memo, with an empty ephemeralPubKey and a "
                           "non-empty metadata, is the only shape, and any other shape is a "
                           "skip at the entry point, not an error",
                  "given": {"ephemeralPubKey_lengths": list(lengths),
                            "metadata_lengths": [0, 1, 57],
                            "ephemeralPubKeys": {str(n): hx(resized(epk + ct, n))
                                                 for n in lengths},
                            "metadatas": {str(n): hx(resized(tag1, n)) for n in (0, 1, 57)},
                            "fields_are": "V5-12's epk || ct and V5-02's first memo's "
                                          "metadata, cut to each length or padded to it with "
                                          "0x11 bytes"},
                  "expect": {"outcome": "a memo if ephemeralPubKey is empty and metadata is "
                                        "not; a skip otherwise"},
                  "wrong": {"note": "raising, or propagating a library exception: anyone can "
                                    "call announce() with any bytes. Or reading a "
                                    f"{n_open}-byte ephemeralPubKey under schemeId 5 as an "
                                    "opening: an ERC-8441 opening is a schemeId 3 payment "
                                    "and carries schemeId 3"}}

    token_block = (bytes.fromhex("eeeeeeee") + bytes.fromhex("ee" * 20)
                   + (10**18).to_bytes(32, "big"))
    assert len(token_block) == 56 and token_block[-1] != tag1[0]
    v["V5-06"] = {"claim": "the view tag is metadata[0], and any later bytes are ignored",
                  "given": {"stealthAddress": hx(addr1),
                            "ephemeralPubKey": "",
                            "metadata_view_tag_only": hx(tag1),
                            "metadata_with_token_block": hx(tag1) + hx(token_block),
                            "memo_is": "V5-02's memo at counter 1"},
                  "expect": {"view_tag_at_index_0": hx(tag1),
                             "outcome": "both metadata values parse, to the same view tag"},
                  "wrong": {"last_byte_of_metadata": hx(token_block[-1:]),
                            "note": "requiring metadata to be exactly one byte, which skips "
                                    "every payment from a sender that follows ERC-5564's "
                                    "token-metadata recommendation; or reading the tag off "
                                    "the end of metadata"}}

    lookahead = 20
    seq = [21, 20, 1, 1, 21, 41, 2, 22]
    window_memos = []
    for c in seq:
        _, t, a = payment(k, c, spending_pt)
        window_memos.append({"stealthAddress": hx(a), "metadata": hx(t),
                             "sent_at_counter": c})
    outcomes = window_outcomes(k, spending_pt, lookahead, seq)
    assert outcomes == ["skip", "match at counter 20", "match at counter 1", "skip",
                        "match at counter 21", "match at counter 41", "skip",
                        "match at counter 22"], outcomes
    v["V5-07"] = {"claim": "the window: a memo is tried at every unmatched counter c >= 1 with "
                           "h - SCAN_LOOKAHEAD < c <= h + SCAN_LOOKAHEAD, h the highest "
                           "counter matched",
                  "given": {"k_pairwise": hx(k), "spending_pk": hx(spending_pk),
                            "SCAN_LOOKAHEAD": lookahead,
                            "state": "V5-12's channel just opened: h = 0, and counter 0 "
                                     "counts as matched, since memos start at counter 1",
                            "memos_in_order": window_memos},
                  "expect": {"outcomes": outcomes,
                             "why": ["21 > 0 + 20", "first memo inside the window",
                                     "out of order, inside the band below h = 20",
                                     "a replay of a matched counter",
                                     "inside the window above h = 20",
                                     "inside the window above h = 21",
                                     "2 <= 41 - 20, below the band",
                                     "22 > 41 - 20, inside the band"]},
                  "wrong": {"note": "trying only counters above h, which loses every memo "
                                    "included out of order; trying every counter below h, "
                                    "which makes the window unbounded; or matching a replayed "
                                    "memo again, which reports one payment twice"}}

    handed_at = 5
    c_handed = chain_key(k, handed_at)
    seq_h = [4, 5, 3, 7, 6, 1]
    handed_memos = []
    for c in seq_h:
        _, t, a = payment(k, c, spending_pt)
        handed_memos.append({"stealthAddress": hx(a), "metadata": hx(t), "sent_at_counter": c})
    outcomes_h = window_outcomes(k, spending_pt, lookahead, seq_h, start=handed_at)
    assert outcomes_h == ["skip", "match at counter 5", "skip", "match at counter 7",
                          "match at counter 6", "skip"], outcomes_h
    v["V5-07a"] = {"claim": "a channel handed over at counter j, as (j, c_j, spending_pk), "
                            "starts with h = j - 1 and every counter below j matched: it "
                            "finds memos at j and above, and none below",
                   "given": {"from": str(handed_at), "chain_key": hx(c_handed),
                             "chain_key_is": "c_5 of V5-12's channel, as V5-01 walks it",
                             "spending_pk": hx(spending_pk),
                             "SCAN_LOOKAHEAD": lookahead,
                             "memos_in_order": handed_memos},
                   "expect": {"outcomes": outcomes_h,
                              "why": ["4 < 5, below the handover",
                                      "the first counter handed over",
                                      "3 < 5, below the handover",
                                      "inside the window above h = 5",
                                      "out of order, inside the band below h = 7",
                                      "1 < 5, below the handover"]},
                   "wrong": {"c_5_read_as_c_1": hx(secret_of_chain_key(c_handed, 1)),
                             "note": "opening the handed-over channel as a new one, with "
                                     "h = 0 and the chain key read as c_1: the secret it "
                                     "derives at counter 1 is no memo's, and the channel's "
                                     "memos at 5 and above are past its window. Or handing "
                                     "over k_pairwise, which gives the delegate counters 1 "
                                     "to 4 as well"}}

    stealth1 = vp.add(spending_pt, vp.mul(vp.h_of_ss(payment_secret(k, 1))[1]))
    lie1 = vp.keccak256(vp.encode_uncompressed(stealth1))[12:32]
    v["V5-08"] = {"claim": "the announced stealthAddress decides a memo: the right view tag "
                           "with another address is a skip",
                  "given": {"k_pairwise": hx(k), "spending_pk": hx(spending_pk),
                            "state": "as V5-07, h = 0",
                            "memo_honest": {"stealthAddress": hx(addr1), "metadata": hx(tag1)},
                            "memo_lie": {"stealthAddress": hx(lie1), "metadata": hx(tag1)}},
                  "expect": {"honest": "match at counter 1", "lie": "skip, and h stays 0"},
                  "wrong": {"note": "matching memos on the one-byte view tag, which a memo "
                                    "for someone else carries with probability 1/256 per "
                                    "counter tried: a scanner with 100 channels and a window "
                                    "of 40 counters would match most foreign memos"}}

    # V5-09 is ERC-KKKK Section 2's options entry, and ships in Section4 with the channel option.
    entries = {"channel": "01", "blob": "02", "both": "03", "high_bit_set": "83",
               "only_reserved_bits": "fc", "zero": "00", "empty": "", "two_bytes": "0300",
               "leading_zero": "0003"}
    reads = {name: options_read(bytes.fromhex(e)) for name, e in entries.items()}
    registered = {name: (hx(options_entry(r)) if options_entry(r) else "none")
                  for name, r in reads.items()}
    assert registered == {"channel": "01", "blob": "02", "both": "03", "high_bit_set": "03",
                          "only_reserved_bits": "none", "zero": "none", "empty": "none",
                          "two_bytes": "none", "leading_zero": "none"}, registered
    v["V5-09"] = {"claim": "the schemeId 5 registry entry is one byte of options: bit 0 opens a "
                           "channel from every schemeId 3 payment, bit 1 reads schemeId 3 "
                           "payments in the blob form, other bits are ignored, and an entry "
                           "of any other length opts into nothing",
                  "given": {"entries": entries,
                            "registered_is": "the entry a registrant would write for what "
                                             "each entry reads as, or none when that is "
                                             "nothing"},
                  "expect": {"channel": {name: r["channel"] for name, r in reads.items()},
                             "blob": {name: r["blob"] for name, r in reads.items()},
                             "registered": registered},
                  "wrong": {"note": "reading a set reserved bit as a reason to ignore the "
                                    "entry, which a later option would then turn off for every "
                                    "older sender; reading the first byte of a longer entry, "
                                    "which two wallets would then read differently; or "
                                    "sending memos or the blob form to a recipient whose "
                                    "entry does not set the bit, whose scanner does not look "
                                    "for them, so the payment is lost. An empty entry is "
                                    "ERC-6538's unregistered"}}

    # ----------------------------------------------------------------------------------
    # V5-10..V5-16 -- a channel from a schemeId 3 payment (ERC-KKKK Sections 3 to 6).
    # ----------------------------------------------------------------------------------
    v["V5-10"] = {"claim": "the channel option's recipient keys are ERC-8441's, and key "
                           "generation is deterministic in the seed: the same 128 bytes "
                           "produce the same three outputs",
                  "given": {"keygen_seed": hx(keygen_seed),
                            "kem_seed_source": f"ML-KEM (d, z) of ACVP keygen tcId "
                                               f"{kg['tcId']}, so the ek below is NIST's "
                                               f"value and not this generator's"},
                  "expect": {"meta_address": hx(meta), "meta_address_bytes": len(meta),
                             "spending_pk": hx(spending_pk),
                             "viewing_pk_ec": hx(viewing_pk_ec),
                             "ek_at": f"meta_address[66:{len(meta)}]",
                             "tracking": hx(delegated), "tracking_bytes": len(delegated),
                             "master": hx(spending_seed),
                             "registered_as": "registerKeys(3, meta_address)"},
                  "wrong": {"note": "calling the KEM's randomness-taking keygen and ignoring "
                                    "kem_seed. The meta-address is still well formed and "
                                    "registration still succeeds, so nothing fails until the "
                                    "owner restores from the seed, gets a different dk, and "
                                    "can open no channel ever made to the registered ek"}}

    v["V5-11"] = {"claim": "the channel-key domain separator is the FIRST input, neither "
                           "appended nor length-prefixed",
                  "provisional": True,
                  "provisional_because": PROVISIONAL_WHY,
                  "given": {"domain_separator": DS_CHANNEL.decode(), "ikm": hx(ikm)},
                  "expect": {"k_pairwise": hx(k)},
                  "wrong": {
                      "appended": hx(hashlib.sha3_256(ikm + DS_CHANNEL).digest()),
                      "length_prefixed": hx(hashlib.sha3_256(
                          bytes([len(DS_CHANNEL)]) + DS_CHANNEL + ikm).digest()),
                      "note": "a different channel key, silently, and with it every payment "
                              "on the channel",
                  }}
    three = ss_ec + ss_pq + epk
    v["V5-12"] = {"claim": "IKM is exactly ss_ec || ss_pq || epk || ct || viewing_pk_ec || ek, "
                           "with ss_ec the x-coordinate alone",
                  "provisional": True,
                  "provisional_because": PROVISIONAL_WHY,
                  "given": {"parts": {"ss_ec": hx(ss_ec), "ss_pq": hx(ss_pq), "epk": hx(epk),
                                      "ct": hx(ct), "viewing_pk_ec": hx(viewing_pk_ec),
                                      "ek": hx(ek)},
                            "esk": f"{esk:064x}",
                            "acvp_encapsulation_tcId": en["tcId"],
                            "m": en["m"],
                            "parts_are": f"epk = esk*G and ss_ec = ECDH(esk, viewing_pk_ec).x, "
                                         f"viewing_pk_ec being V5-10's; ek, ct and ss_pq are "
                                         f"ACVP encapsulation tcId {en['tcId']}, "
                                         f"(ct, ss_pq) = ML-KEM.Encaps_internal(ek, m)"},
                  "expect": {"k_pairwise": hx(k)},
                  "wrong": {
                      "three_field_form": hx(hashlib.sha3_256(DS_CHANNEL + three).digest()),
                      "kem_only": hx(hashlib.sha3_256(b"pq-stealth/pairwise-pq/v1"
                                                      + ss_pq).digest()),
                      "ss_ec_compressed_33": hx(channel_key(
                          vp.encode_compressed(shared_pt), ss_pq, epk, ct, viewing_pk_ec, ek)),
                      "note": "any other order, and any omission -> a different channel key. "
                              "The three-field form ss_ec || ss_pq || epk is the likeliest "
                              "omission, SHA3-256(\"pq-stealth/pairwise-pq/v1\" || ss_pq) is "
                              "the KEM-only channel key of a scheme with no EC half, and the "
                              "33-byte compressed shared point in place of its x-coordinate "
                              "is the likeliest ECDH encoding error",
                  }}
    ct2 = bytes.fromhex(t1["encapsulation"][1]["c"])
    v["V5-12a"] = {"claim": "ct is bound in",
                   "given": {"ct_a": hx(ct), "ct_b": hx(ct2),
                             "ct_b_is": f"the c of ACVP encapsulation tcId "
                                        f"{t1['encapsulation'][1]['tcId']}",
                             "everything_else": "V5-12's parts"},
                   "expect": {"k_a": hx(k),
                              "k_b": hx(channel_key(ss_ec, ss_pq, epk, ct2, viewing_pk_ec, ek)),
                              "assertion": "different"},
                   "wrong": {"note": "the same key. Hashing both ciphertexts in is what lets "
                                     "the combiner stay IND-CCA when only one component KEM "
                                     "is (Giacon-Heuer-Poettering, PKC 2018; the "
                                     "KeyCombineCCA_H of SP 800-227 Section 4.6.3)"}}
    vpk2 = vp.encode_compressed(vp.mul(int.from_bytes(bytes([0x55]) * 32, "big")))
    v["V5-12b"] = {"claim": "viewing_pk_ec is bound in",
                   "given": {"viewing_pk_ec_a": hx(viewing_pk_ec),
                             "viewing_pk_ec_b": hx(vpk2),
                             "viewing_ec_b": hx(bytes([0x55]) * 32),
                             "everything_else": "V5-12's parts"},
                   "expect": {"k_a": hx(k),
                              "k_b": hx(channel_key(ss_ec, ss_pq, epk, ct, vpk2, ek)),
                              "assertion": "different"},
                   "wrong": {"note": "the same key: nothing would bind the channel to the "
                                     "recipient's identity"}}
    flipped = bytes([epk[0] ^ 0x01]) + epk[1:]
    v["V5-12c"] = {"claim": "epk MUST be bound in",
                   "given": {"epk": hx(epk), "epk_parity_flipped": hx(flipped),
                             "everything_else": "V5-12's parts"},
                   "expect": {"k_a": hx(k),
                              "k_b": hx(channel_key(ss_ec, ss_pq, flipped, ct, viewing_pk_ec,
                                                    ek)),
                              "assertion": "different"},
                   "wrong": {"note": "the same key: the flipped point has the same "
                                     "x-coordinate, so without epk in the IKM this is a "
                                     "replay with a different-looking opening"}}

    # V5-13: the same six inputs under ERC-8441's separator give ERC-8441's payment secret, and
    # the schemeId 3 announcement built from it IS the opening.
    ss3, tag3, addr3 = erc8441_payment(ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek, spending_pt)
    assert ss3 != k
    v["V5-13"] = {"claim": "the opening is ERC-8441's schemeId 3 announcement, unchanged, and "
                           "the channel key is not its payment secret",
                  "given": {"everything_else": "V5-12's parts",
                            "erc8441_domain_separator": DS_HYBRID_ERC8441.decode(),
                            "spending_pk": hx(spending_pk)},
                  "expect": {"ss_3": hx(ss3),
                             "announcement": {"schemeId": 3,
                                              "stealthAddress": hx(addr3),
                                              "ephemeralPubKey": hx(epk + ct),
                                              "metadata": hx(tag3)},
                             "k_pairwise": hx(k),
                             "assertion": "k_pairwise differs from ss_3"},
                  "wrong": {"k_from_erc8441_separator": hx(ss3),
                            "k_from_ss_3": hx(hashlib.sha3_256(DS_CHANNEL + ss3).digest()),
                            "note": "reusing \"pq-stealth/hybrid-payment/v1\" for the channel "
                                    "key, which makes it the base payment's secret, so that "
                                    "secret and one memo key would give the master key; or "
                                    "deriving the channel key from ss_3 alone, which hands the "
                                    "channel to anyone given that one payment's secret"}}

    dv = next(c for c in t1["decapsulation"] if c["reason"] == "valid decapsulation")
    dk_v = bytes.fromhex(dv["dk"])
    ek_v = dk_v[EK_IN_DK]
    assert hashlib.sha3_256(ek_v).digest() == dk_v[H_EK_IN_DK], \
        "ek is not embedded in this dk where FIPS 203 puts it"
    ct_v = bytes.fromhex(dv["c"])
    ss_pq_v = bytes.fromhex(dv["k"])
    ss3_v, tag3_v, addr3_v = erc8441_payment(ss_ec, ss_pq_v, epk, ct_v, viewing_pk_ec, ek_v,
                                              spending_pt)
    k_v = channel_key(ss_ec, ss_pq_v, epk, ct_v, viewing_pk_ec, ek_v)
    stealth_v = vp.add(spending_pt, vp.mul(vp.h_of_ss(ss3_v)[1]))
    lie = vp.keccak256(vp.encode_uncompressed(stealth_v))[12:32]
    assert lie != addr3_v
    _, tag1_v, addr1_v = payment(k_v, 1, spending_pt)
    v["V5-14"] = {"claim": "the announced stealthAddress decides an opening: a matched "
                           "schemeId 3 payment opens its channel at h = 0, and one whose view "
                           "tag matches and whose address does not opens nothing",
                  "given": {"acvp_decapsulation_tcId": dv["tcId"],
                            "acvp_reason": dv["reason"],
                            "dk": ACVP_DK.format(tc=dv["tcId"]),
                            "ek": hx(ek_v),
                            "ek_source": EK_SOURCE,
                            "viewing_ec": hx(v_ec_seed),
                            "viewing_pk_ec": hx(viewing_pk_ec),
                            "spending_pk": hx(spending_pk),
                            "recipient_is": RECIPIENT_EXPANDED.format(tc=dv["tcId"]),
                            "opening": {"schemeId": 3,
                                        "ephemeralPubKey": hx(epk + ct_v),
                                        "metadata": hx(tag3_v)},
                            "stealthAddress_honest": hx(addr3_v),
                            "stealthAddress_lie": hx(lie)},
                  "expect": {"ss_ec": hx(ss_ec), "ss_pq": hx(ss_pq_v), "ss_3": hx(ss3_v),
                             "view_tag": hx(tag3_v),
                             "stealth_pk": hx(vp.encode_compressed(stealth_v)),
                             "address": hx(addr3_v),
                             "k_pairwise": hx(k_v),
                             "first_memo": {"counter": 1, "stealthAddress": hx(addr1_v),
                                            "metadata": hx(tag1_v)},
                             "honest": "match at counter 0, and the channel is opened at h = 0",
                             "lie": "skip, and no channel is opened"},
                  "wrong": {"note": "deciding on the one-byte view tag, which matches in both "
                                    "and lets 1 in 256 foreign schemeId 3 payments through: "
                                    "such a scanner reports a payment at an address the "
                                    "announcement does not name, and opens a channel on it"}}

    dc = next(c for c in t1["decapsulation"] if c["reason"] == "modified ciphertext")
    dk_r = bytes.fromhex(dc["dk"])
    ek_r = dk_r[EK_IN_DK]
    assert hashlib.sha3_256(ek_r).digest() == dk_r[H_EK_IN_DK], \
        "ek is not embedded in this dk where FIPS 203 puts it"
    ct_r = bytes.fromhex(dc["c"])
    ss_pq_r = bytes.fromhex(dc["k"])
    ss3_r, tag3_r, addr3_r = erc8441_payment(ss_ec, ss_pq_r, epk, ct_r, viewing_pk_ec, ek_r,
                                              spending_pt)
    k_r = channel_key(ss_ec, ss_pq_r, epk, ct_r, viewing_pk_ec, ek_r)
    announced_tag = bytes([tag3_r[0] ^ 0x01])
    v["V5-15"] = {"claim": "a view-tag mismatch is a skip that opens nothing, and "
                           "decapsulation does not fail",
                  "given": {"acvp_decapsulation_tcId": dc["tcId"],
                            "acvp_reason": dc["reason"],
                            "dk": ACVP_DK.format(tc=dc["tcId"]),
                            "ek": hx(ek_r),
                            "ek_source": EK_SOURCE,
                            "viewing_ec": hx(v_ec_seed),
                            "viewing_pk_ec": hx(viewing_pk_ec),
                            "spending_pk": hx(spending_pk),
                            "recipient_is": RECIPIENT_EXPANDED.format(tc=dc["tcId"]),
                            "opening": {"schemeId": 3,
                                        "stealthAddress": hx(addr3_r),
                                        "ephemeralPubKey": hx(epk + ct_r),
                                        "metadata": hx(announced_tag)}},
                  "expect": {"decapsulation": "returns 32 bytes and does NOT fail",
                             "ss_ec": hx(ss_ec),
                             "ss_pq": hx(ss_pq_r),
                             "ss_3": hx(ss3_r),
                             "derived_view_tag": hx(tag3_r),
                             "k_pairwise_if_matched": hx(k_r),
                             "outcome": "skip, and no channel is opened",
                             "outcome_with_derived_view_tag":
                                 "match at counter 0, and the channel is opened"},
                  "wrong": {"note": "opening a channel because decapsulation succeeded. It "
                                    "always does, since ML-KEM rejects implicitly, as this "
                                    "NIST case shows, so such a scanner keeps one channel "
                                    "for every schemeId 3 payment anyone publishes. "
                                    "Raising on the mismatch is the other error: announce() is "
                                    "permissionless, so an error path there is a scanner "
                                    "denial of service (ERC-KKKK Section 7)"}}

    v["V5-16"] = {"claim": "a replayed opening opens one channel and reports no second "
                           "payment, and re-delivers the channel to a scanner that missed the "
                           "opening",
                  "given": {"opening": {"schemeId": 3,
                                        "stealthAddress": hx(addr3_v),
                                        "ephemeralPubKey": hx(epk + ct_v),
                                        "metadata": hx(tag3_v)},
                            "memo_at_counter_1": {"schemeId": 5,
                                                  "stealthAddress": hx(addr1_v),
                                                  "ephemeralPubKey": "",
                                                  "metadata": hx(tag1_v)},
                            "recipient_is": "V5-14's",
                            "received_in_order": {
                                "one_scanner": ["opening", "memo_at_counter_1", "opening"],
                                "missed_opening": ["memo_at_counter_1", "opening",
                                                   "memo_at_counter_1"]},
                            "missed_opening_is": "a scanner that never saw the opening (its "
                                                 "data was unavailable) scans the memo, then "
                                                 "receives the opening again, then rescans"},
                  "expect": {"k_pairwise": hx(k_v),
                             "outcomes": {
                                 "one_scanner": ["match at counter 0, channel opened",
                                                 "match at counter 1",
                                                 "skip: the channel is already open"],
                                 "missed_opening": ["skip: no open channel",
                                                    "match at counter 0, channel opened",
                                                    "match at counter 1"]},
                             "channels_open": 1, "highest_counter": 1},
                  "wrong": {"note": "opening the channel again, which rewinds h and re-reports "
                                    "old memos, or reporting counter 0 twice; or refusing a "
                                    "replayed opening outright, which leaves a scanner that "
                                    "missed it with no way to get its channel back"}}

    # ----------------------------------------------------------------------------------
    # VB-01..VB-05 -- the blob option (ERC-BBBB Sections 3 to 7), V5-14's opening with its ct
    # in a blob. The
    # versioned hash is a placeholder: no KZG arithmetic here, and none in the reference.
    # ----------------------------------------------------------------------------------
    vh = (bytes([VERSIONED_HASH_VERSION_KZG])
          + hashlib.sha256(b"ERC-BBBB test vectors: a placeholder, not a KZG commitment")
          .digest()[1:])
    vh_is = ("a placeholder, 0x01 || SHA256(\"ERC-BBBB test vectors: a placeholder, not a KZG "
             "commitment\")[1..32]: not the versioned hash of VB-01's blob, whose KZG "
             "commitment these rows do not compute")
    fe_per_ct = field_elements_per_ct()
    blob_index = 7
    blob = bytearray(BYTES_PER_BLOB)
    place(blob, blob_index, ct_v)
    blob = bytes(blob)
    span = slice(BYTES_PER_FIELD_ELEMENT * blob_index,
                 BYTES_PER_FIELD_ELEMENT * (blob_index + fe_per_ct))
    fes = [blob[span][BYTES_PER_FIELD_ELEMENT * j:BYTES_PER_FIELD_ELEMENT * (j + 1)]
           for j in range(fe_per_ct)]
    assert fe_per_ct == 51 and max_index() == 4045
    assert all(fe[0] == 0 and int.from_bytes(fe, "big") < BLS_MODULUS for fe in fes)
    assert ct_at(blob, blob_index) == ct_v
    assert not any(blob[:span.start]) and not any(blob[span.stop:])
    padding = fe_per_ct * PAYLOAD_BYTES_PER_FIELD_ELEMENT - CT_BYTES
    assert padding == 13 and not any(fes[-1][BYTES_PER_FIELD_ELEMENT - padding:])

    def first_out_of_range(chunks: list[bytes]) -> dict:
        j = next(j for j, c in enumerate(chunks) if int.from_bytes(c, "big") >= BLS_MODULUS)
        return {"field_element": j, "value": hx(chunks[j])}

    contiguous = [ct_v[32 * j:32 * (j + 1)] for j in range(CT_BYTES // 32)]
    zero_last = [ct_v[31 * j:31 * (j + 1)].ljust(31, b"\x00") + b"\x00" for j in range(fe_per_ct)]
    v["VB-01"] = {"claim": "a ciphertext in a blob takes 51 field elements from its index, 31 "
                           "bytes into bytes 1 to 31 of each, with byte 0 zero and the 13 "
                           "bytes after the ciphertext zero",
                  "given": {"ct": hx(ct_v),
                            "ct_is": f"V5-14's: the c of ACVP decapsulation tcId {dv['tcId']}",
                            "index": blob_index},
                  "expect": {"field_elements_from": blob_index,
                             "field_elements": [hx(fe) for fe in fes],
                             "padding_bytes": padding,
                             "bls_modulus": f"{BLS_MODULUS:064x}",
                             "every_field_element_below_the_modulus": True,
                             "blob_elsewhere": "zero"},
                  "wrong": {"thirty_two_bytes_per_field_element": first_out_of_range(contiguous),
                            "zero_byte_last": first_out_of_range(zero_last),
                            "note": "packing 32 ciphertext bytes per field element, or putting "
                                    "the zero byte last: field elements are big-endian, and "
                                    "the one shown is at or above the BLS12-381 modulus, so "
                                    "the blob is invalid and no transaction carries it"}}

    blob_form = epk + vh + blob_index.to_bytes(2, "big")
    ds_blob = b"pq-stealth/hybrid-payment-blob/v1"
    ss3_blob_ds = channel_key(ss_ec, ss_pq_v, epk, ct_v, viewing_pk_ec, ek_v, ds_blob)
    calldata_form = {"schemeId": 3, "stealthAddress": hx(addr3_v),
                     "ephemeralPubKey": hx(epk + ct_v), "metadata": hx(tag3_v)}
    blob_announcement = {"schemeId": 3, "stealthAddress": hx(addr3_v),
                         "ephemeralPubKey": hx(blob_form), "metadata": hx(tag3_v)}
    le_index = int.from_bytes(blob_index.to_bytes(2, "little"), "big")
    assert le_index <= max_index() and ct_at(blob, le_index) == bytes(CT_BYTES)
    v["VB-02"] = {"claim": "the blob form is announce(3, address(ss_3), epk || versioned_hash "
                           "|| u16be(index), view_tag(ss_3)): the calldata form's payment, "
                           "with ct moved to the blob and its secret, address, view tag and "
                           "channel key unchanged",
                  "given": {"calldata_form": calldata_form,
                            "calldata_form_is": "V5-14's opening",
                            "versioned_hash": hx(vh), "versioned_hash_is": vh_is,
                            "index": blob_index},
                  "expect": {"blob_form": blob_announcement,
                             "ephemeral_pub_key_bytes": len(blob_form),
                             "ss_3": hx(ss3_v), "k_pairwise": hx(k_v),
                             "same_as": "V5-14's ss_3, address, view tag and k_pairwise"},
                  "wrong": {"index_little_endian": {
                                "ephemeralPubKey": hx(epk + vh + blob_index.to_bytes(2, "little")),
                                "reads_field_element": le_index,
                                "ct_read": "1568 zero bytes: VB-01's blob is zero there"},
                            "blob_domain_separator": {
                                "domain_separator": ds_blob.decode(),
                                "ss_3": hx(ss3_blob_ds),
                                "stealthAddress": hx(address_of_ss(spending_pt, ss3_blob_ds))},
                            "note": "a big-endian index read little-endian points elsewhere in "
                                    "the blob; and a blob form with its own payment secret "
                                    "pays an address no ERC-8441 scanner derives, and is not "
                                    "the same payment as its calldata form, so announcing it "
                                    "again in calldata does not recover it"}}

    def form_case(name: str, scheme_id: int, e: bytes, md: bytes) -> tuple[dict, dict]:
        return ({"name": name, "schemeId": scheme_id, "stealthAddress": hx(addr3_v),
                 "ephemeralPubKey": hx(e), "metadata": hx(md)},
                {"name": name, **blob_form_of(scheme_id, e, md)})

    def with_index(i: int) -> bytes:
        return blob_form[:65] + i.to_bytes(2, "big")

    def with_version(b: int) -> bytes:
        return blob_form[:33] + bytes([b]) + blob_form[34:]

    off_curve = b"\x02" + b"\xff" * 32
    assert not is_point(off_curve)
    cases = [form_case(*c) for c in [
        ("blob form", 3, blob_form, tag3_v),
        ("blob form, token metadata", 3, blob_form, tag3_v + b"\xee" * 56),
        ("calldata form", 3, epk + ct_v, tag3_v),
        ("empty", 3, b"", tag3_v),
        ("33 bytes", 3, epk, tag3_v),
        ("66 bytes", 3, blob_form[:66], tag3_v),
        ("68 bytes", 3, blob_form + b"\x00", tag3_v),
        ("1600 bytes", 3, (epk + ct_v)[:1600], tag3_v),
        ("1602 bytes", 3, epk + ct_v + b"\x00", tag3_v),
        ("index 4045", 3, with_index(4045), tag3_v),
        ("index 4046", 3, with_index(4046), tag3_v),
        ("index 65535", 3, with_index(65535), tag3_v),
        ("version 0x00", 3, with_version(0x00), tag3_v),
        ("version 0x02", 3, with_version(0x02), tag3_v),
        ("epk off the curve", 3, off_curve + blob_form[33:], tag3_v),
        ("no metadata", 3, blob_form, b""),
        ("schemeId 5", 5, blob_form, tag3_v),
        ("schemeId 1", 1, blob_form, tag3_v),
    ]]
    v["VB-03"] = {"claim": "a schemeId 3 announcement is the calldata form at 1601 bytes, the "
                           "blob form at 67 with version byte 0x01 and an index of at most "
                           "4045, and otherwise a skip; the blob form is schemeId 3's alone",
                  "given": {"announcements": [c for c, _ in cases],
                            "built_from": "VB-02's blob form and V5-14's opening"},
                  "expect": {"forms": [f for _, f in cases]},
                  "wrong": {"note": "reading a 67-byte field under schemeId 5, where only an "
                                    "empty one is a memo; accepting an index past 4045, whose "
                                    "ciphertext would run off the blob; or accepting another "
                                    "version, whose commitment this form does not define"}}

    ct_off_by_one = ct_at(blob, blob_index + 1)
    assert ct_off_by_one == ct_v[31:] + bytes(31)
    v["VB-04"] = {"claim": "a scanner reads ct from the blob the announcement names, at its "
                           "index, and matches the payment as ERC-8441 does; with no "
                           "blob of that versioned hash in the announcement's block the "
                           "announcement is a skip, and with the blob unobtainable it is held "
                           "unresolved and nothing is reported",
                  "given": {"blob_form": blob_announcement,
                            "blob_is": "VB-01's: zero except field elements 7 to 57",
                            # The recipient in full, so that ERC-BBBB's file stands without
                            # ERC-KKKK's: the same keys as V5-14's.
                            "acvp_decapsulation_tcId": dv["tcId"],
                            "dk": ACVP_DK.format(tc=dv["tcId"]),
                            "ek": hx(ek_v),
                            "ek_source": EK_SOURCE,
                            "viewing_ec": hx(v_ec_seed),
                            "viewing_pk_ec": hx(viewing_pk_ec),
                            "spending_pk": hx(spending_pk),
                            "recipient_is": "V5-14's: " + RECIPIENT_EXPANDED.format(tc=dv["tcId"])},
                  "expect": {"ct_read_is": "V5-14's ct",
                             "ss_ec": hx(ss_ec), "ss_pq": hx(ss_pq_v),
                             "ss_3": hx(ss3_v), "view_tag": hx(tag3_v),
                             "address": hx(addr3_v), "k_pairwise": hx(k_v),
                             "first_memo": {"counter": 1, "stealthAddress": hx(addr1_v),
                                            "metadata": hx(tag1_v)},
                             "by_lookup": {
                                 "read": "match at counter 0, channel opened",
                                 "not_in_block": "skip",
                                 "unavailable": "held unresolved, nothing reported"}},
                  "wrong": {"index_off_by_one": {
                                "index": blob_index + 1,
                                "ct_read": "ct[31..1568] followed by 31 zero bytes"},
                            "note": "reading another field element than the index names gives "
                                    "other bytes, which decapsulate to a pseudorandom ss_pq "
                                    "and open nothing. Treating an unobtainable blob as a skip "
                                    "is the other error: the payment is then lost for good, "
                                    "where holding it lets it be recovered"}}

    # VB-05: unresolved announcements and their recovery, run from the prose. The recipient
    # holds V5-14's KEM key, which NIST gives in expanded form with one ciphertext, ct_v, and
    # its ss_pq: every delivery below carries ct_v, and a wrong one differs in epk or in the
    # held announcement's address. A wrong ct under that key has no NIST ss_pq (PLAN).
    v_scalar = int.from_bytes(v_ec_seed, "big")

    def authenticates(entry: dict, epk_d: bytes, ct_d: bytes) -> bool:
        """ERC-8441's match for delivered data against a held announcement's fields."""
        assert ct_d == ct_v, "only ct_v has a NIST ss_pq under this recipient's key"
        ss_ec_d = vp.mul(v_scalar, vp.decode_compressed(epk_d))[0].to_bytes(32, "big")
        _, tag_d, addr_d = erc8441_payment(ss_ec_d, ss_pq_v, epk_d, ct_d, viewing_pk_ec,
                                           ek_v, spending_pt)
        return tag_d == entry["tag"] and addr_d == entry["addr"]

    held_forms = {"honest": {"epk": epk, "vh": vh, "index": blob_index, "tag": tag3_v,
                             "addr": addr3_v},
                  "lie": {"epk": epk, "vh": vh, "index": blob_index, "tag": tag3_v,
                          "addr": lie}}
    deliveries = {"epk_ct": epk + ct_v, "flipped_epk_ct": flipped + ct_v}

    def recovery(steps: list[dict]) -> tuple[list[str], int]:
        channels: dict[bytes, dict] = {}
        held: list[tuple[int, dict]] = []
        out = []

        def resolve(data: bytes) -> tuple[int, dict] | None:
            """Every held announcement the data authenticates against is the same payment:
            all are resolved, and the first block it was announced in is kept (Section 7)."""
            found = [(b, e) for b, e in held
                     if e["epk"] == data[:33] and authenticates(e, data[:33], data[33:])]
            held[:] = [h for h in held if h not in found]
            return min(found, key=lambda h: h[0]) if found else None

        for st in steps:
            item = st["item"]
            if item == "blob form, blob unavailable":
                entry = held_forms[st["announcement"]]
                if any(e == entry for _, e in held):
                    first = next(b for b, e in held if e == entry)
                    out.append(f"held already, from block {first}")
                else:
                    held.append((st["block"], entry))
                    out.append("held unresolved, nothing reported")
            elif item == "memo at counter 1":
                ch = channels.get(k_v)
                if ch is None:
                    out.append("skip: no open channel")
                    continue
                _, t, a = payment(k_v, 1, spending_pt)
                assert (t, a) == (tag1_v, addr1_v)
                if 1 in ch["matched"]:
                    out.append("skip")
                else:
                    ch["matched"].add(1)
                    out.append("match at counter 1")
            elif item == "delivered":
                found = resolve(deliveries[st["data"]])
                if found is None:
                    out.append("skip: authenticates against nothing held")
                elif k_v in channels:
                    out.append("skip: the channel is already open, and the held "
                               "announcement is resolved")
                else:
                    channels[k_v] = {"matched": {0}}
                    out.append(f"match at counter 0, channel opened, rescan from block "
                               f"{found[0]}")
            elif item == "calldata form":
                # Its epk || ct is tried against the held announcements first, so a payment
                # held since an earlier block rescans from that block, not this one.
                assert authenticates(held_forms["honest"], epk, ct_v)
                found = resolve(epk + ct_v)
                if k_v in channels:
                    out.append("skip: the channel is already open"
                               + (", and the held announcement is resolved" if found else ""))
                    continue
                channels[k_v] = {"matched": {0}}
                out.append("match at counter 0, channel opened"
                           + (f", rescan from block {found[0]}" if found else ""))
            elif item == "verified blob":
                named = [(b, e) for b, e in held if e["vh"] == vh]
                held[:] = [(b, e) for b, e in held if e["vh"] != vh]
                texts = []
                for block, entry in named:
                    ct_d = ct_at(blob, entry["index"])
                    if not authenticates(entry, entry["epk"], ct_d):
                        texts.append("decided: skip")
                    elif k_v in channels:
                        texts.append("decided: the channel is already open")
                    else:
                        channels[k_v] = {"matched": {0}}
                        texts.append(f"match at counter 0, channel opened, rescan from "
                                     f"block {block}")
                out.append("; ".join(texts) if texts else "nothing held names it")
            else:
                raise AssertionError(item)
        return out, len(held)

    def unavailable(name: str, block: int) -> dict:
        return {"item": "blob form, blob unavailable", "announcement": name, "block": block}

    sequences = {
        "late_delivery": [unavailable("honest", 100),
                          {"item": "memo at counter 1"},
                          {"item": "delivered", "data": "epk_ct"},
                          {"item": "memo at counter 1"},
                          {"item": "calldata form", "block": 160}],
        "announced_again_in_calldata": [unavailable("honest", 100),
                                        {"item": "memo at counter 1"},
                                        {"item": "calldata form", "block": 150},
                                        {"item": "memo at counter 1"},
                                        {"item": "delivered", "data": "epk_ct"}],
        "wrong_data": [unavailable("lie", 100),
                       {"item": "delivered", "data": "epk_ct"},
                       {"item": "delivered", "data": "flipped_epk_ct"}],
        "archived_blob": [unavailable("honest", 100),
                          unavailable("honest", 140),
                          {"item": "verified blob"}],
    }
    results = {name: recovery(steps) for name, steps in sequences.items()}
    assert results["late_delivery"][0][2].endswith("rescan from block 100")
    assert results["announced_again_in_calldata"][0][2].endswith("rescan from block 100")
    assert results["wrong_data"][1] == 1
    v["VB-05"] = {"claim": "a held announcement reports nothing until data delivered for it "
                           "authenticates under ERC-8441's match: epk || ct from anyone, the "
                           "same payment announced again in the calldata form, or a blob "
                           "checked against its versioned hash. Data that does not "
                           "authenticate leaves it held, and the channel is opened once",
                  "given": {"held": {
                                "honest": blob_announcement,
                                "lie": {**blob_announcement, "stealthAddress": hx(lie)}},
                            "held_are": "VB-02's blob form, and the same with V5-14's lying "
                                        "address",
                            "delivered": {name: hx(d) for name, d in deliveries.items()},
                            "delivered_are": "V5-14's epk || ct; and the same ct after V5-12c's "
                                             "epk, its parity byte flipped",
                            "calldata_form": calldata_form,
                            "memo_at_counter_1": {"schemeId": 5,
                                                  "stealthAddress": hx(addr1_v),
                                                  "ephemeralPubKey": "",
                                                  "metadata": hx(tag1_v)},
                            "verified_blob_is": "VB-01's blob, checked against the versioned "
                                                "hash by the caller",
                            "recipient_is": "VB-04's",
                            "sequences": [{"name": name, "steps": steps}
                                          for name, steps in sequences.items()]},
                  "expect": {"k_pairwise": hx(k_v),
                             "outcomes": [{"name": name, "outcomes": out, "held_after": n}
                                          for name, (out, n) in results.items()]},
                  "wrong": {"note": "reporting a held announcement as a payment, or as no "
                                    "payment, before anything authenticates; dropping it when "
                                    "delivered data fails to authenticate, which lets anyone "
                                    "who sends wrong data first cancel the recovery; "
                                    "reporting the payment again when the calldata form and "
                                    "the delivered data both arrive; or scanning the "
                                    "channel's memos only from the calldata form's block, "
                                    "which misses the memo sent after the blob form"}}
    return v


# Sections 2 to 5 share one builder. Its rows depend on one another (V5-01 to V5-09 start from
# V5-12's key and the VB rows from V5-14's opening), and splitting them would split that
# dependency across builders. Each group emits only the rows the plan lists under it, and
# `main` runs each builder once.
BUILDERS = {"1": lambda t1: group_1(), "2": channel_rows, "3": channel_rows, "4": channel_rows,
            "5": channel_rows}


def canonical(row) -> str:
    """A row's canonical text, for comparing a fresh generation against a committed file.

    A FULL ROUND TRIP, not just a dump. `sort_keys` orders INTEGER keys numerically and the same
    keys, once parsed from JSON, are strings ordered lexicographically -- so `{0: .., 5: ..,
    16: ..}` dumps as 0, 5, 16 and its own parsed form dumps as 0, 16, 5. An offset map with
    integer keys, and that alone reported it stale against a byte-identical file: a false positive
    in a staleness gate, which is the kind that teaches a reader to ignore it. Tuples are the same
    story in a different key -- a builder returning one dumps an array and reads back a list.

    **Hoisted out of `main`** so it can be tested directly. As a closure the only way to
    reach it is through the CLI, and a mutation removing the round trip would then survive
    the whole suite: nothing in the tree *emits* an integer key or a tuple by a path the
    self-test exercises, so the guard could not be shown to do anything. A guard that cannot
    be made to fail is a comment.
    """
    return json.dumps(json.loads(json.dumps(row)), sort_keys=True)


def main(argv: list[str]) -> int:
    args = argv[1:]
    out_dir = "vectors"
    # `--check` regenerates into memory and compares against what is committed, writing
    # nothing. A gate that
    # needs write access is a gate an independent reviewer cannot run.
    check_only = "--check" in args
    if check_only:
        args.remove("--check")
    if "--out" in args:
        k = args.index("--out")
        if k + 1 >= len(args):
            print("usage error: --out needs a value", file=sys.stderr)
            return 2
        out_dir = args[k + 1]
        del args[k:k + 2]
    bad = [a for a in args if a.startswith("-")]
    if bad or len(args) > 1:
        print(f"usage error: unexpected argument(s) {bad or args[1:]}", file=sys.stderr)
        print(__doc__, file=sys.stderr)
        return 2
    root = Path(args[0] if args else ".").resolve()
    if not (root / PLAN).is_file():
        print(f"usage error: no plan at {root / PLAN}", file=sys.stderr)
        return 2
    if not (root / TIER1).is_file():
        print(f"usage error: no vendored ACVP file at {root / TIER1}. Tier 1 is NIST's and "
              f"this generator does not compute it.", file=sys.stderr)
        return 2

    rows = plan_rows(root)
    plan_groups = set(rows)
    supported_groups = set(GROUPS)
    if plan_groups != supported_groups:
        missing_groups = sorted(supported_groups - plan_groups)
        unsupported_groups = sorted(plan_groups - supported_groups)
        if missing_groups:
            print(f"FAIL: plan is missing supported section(s): "
                  f"{', '.join("Section" + group for group in missing_groups)}",
                  file=sys.stderr)
        if unsupported_groups:
            print(f"FAIL: plan contains unsupported section(s): "
                  f"{', '.join("Section" + group for group in unsupported_groups)}",
                  file=sys.stderr)
        return 1
    repeated = repeated_ids(rows)
    if repeated:
        print("FAIL: PLAN lists the same id more than once in a section:", file=sys.stderr)
        for line in repeated:
            print(f"  {line}", file=sys.stderr)
        return 1
    shared = ids_in_several_sections(rows)
    if shared:
        print("FAIL: PLAN lists the same id in more than one section:", file=sys.stderr)
        for line in shared:
            print(f"  {line}", file=sys.stderr)
        return 1
    t1 = tier1(root)

    # The ML-KEM library's acceptance test, run on EVERY invocation rather than once by hand.
    # It is not trusted because it is popular; it is trusted for exactly the NIST tuples it
    # reproduces, and a disagreement is a hard failure because every KEM-bearing row below
    # would otherwise be built on it silently. The shipped rows use vendored ACVP values, so
    # an absent optional implementation does not reduce generator coverage.
    if vp.have_kem():
        disagreements = vp.acvp_selftest(t1)
        checks = (len(t1.get("keygen", []))
                  + 2 * len(t1.get("encapsulation", []))
                  + len(t1.get("decapsulation", [])))
        rejections = sum(1 for c in t1.get("decapsulation", [])
                         if c.get("reason") == "modified ciphertext")
        print(f"ML-KEM: kyber-py, acceptance test against the vendored NIST ACVP file -- "
              f"{checks - len(disagreements)} matched, {len(disagreements)} differed "
              f"({rejections} of them IMPLICIT-REJECTION cases)")
        # A count of zero rejection cases means the file lost them, and the oracle would then
        # be silently weakened: strong on keygen and encapsulation, blind on the
        # path V5-15 is emitted through.
        if rejections == 0:
            print("\nFAIL: the vendored ACVP file carries no `modified ciphertext` "
                  "decapsulation case, so implicit rejection -- the property ERC-KKKK Section 6's "
                  "opening rule rests on -- has no external witness.",
                  file=sys.stderr)
            return 1
        if disagreements:
            for d in disagreements:
                print(f"  {d}", file=sys.stderr)
            print("\nFAIL: the ML-KEM implementation disagrees with NIST. Every row below "
                  "would be built on it.", file=sys.stderr)
            return 1
    else:
        print("ML-KEM: absent (kyber-py not installed) -- optional ACVP implementation "
              "cross-check not run; all rows still build from vendored NIST values")

    dest = root / out_dir
    dest.mkdir(parents=True, exist_ok=True)

    emitted = 0
    manifest: dict[str, dict] = {}
    missing: list[str] = []
    skipped_rows: list[str] = []
    stale: list[str] = []
    print(f"groups: {', '.join("Section" + g for g in GROUPS)}")
    # Keyed by builder, so a builder shared by several groups runs once.
    built_by: dict = {}
    for g in GROUPS:
        want = rows.get(g)
        if want is None:
            print(f"  Section{g}: the plan has no group for it", file=sys.stderr)
            return 1
        builder = BUILDERS.get(g)
        if builder not in built_by:
            built_by[builder] = builder(t1) if builder else {}
        built = built_by[builder]
        # `slots` are the rows that are fixtures. Reporting a withdrawn or reserved row as
        # missing would demand a fixture for a requirement the plan does not make; emitting
        # one would make it.
        slots = [rid for rid, cell in want if not not_a_fixture(cell)]
        skipped_rows.extend(f"Section{g} {rid}" for rid, cell in want if not_a_fixture(cell))
        body: dict[str, dict] = {}
        for rid in slots:
            if rid in built:
                body[rid] = built[rid]
                emitted += 1
            else:
                missing.append(f"Section{g} {rid}")
        # The plan is the authority on the row set: a slot the plan lists and this file does
        # not build is a finding, not a silent omission.
        f = dest / f"section-{g.replace('.', '_')}.json"
        blob = (json.dumps({"section": f"Section{g}", "vectors": body},
                           indent=2) + "\n").encode("utf-8")
        if check_only:
            if not f.is_file():
                stale.append(f"{f.name}: absent")
                print(f"  Section{g}: {f.name} ABSENT")
                continue
            try:
                committed_file = json.loads(f.read_text(encoding="utf-8"))
            except json.JSONDecodeError as e:
                stale.append(f"{f.name}: not valid JSON ({e})")
                print(f"  Section{g}: {f.name} UNREADABLE")
                continue
            if not isinstance(committed_file, dict):
                stale.append(f"{f.name}: top level is not an object")
                print(f"  Section{g}: {f.name} UNREADABLE")
                continue
            committed = committed_file.get("vectors", {})
            if not isinstance(committed, dict):
                committed = {}
            # Compared through `json.dumps`, NOT as Python objects. A tuple in a row
            # serialises to a JSON array and parses back as a list, so `dict != dict` on a
            # freshly built row against a parsed one reports a difference that does not
            # exist in the file — a row reads as stale in a tree whose committed file is
            # byte-identical to a fresh generation. A false positive in a staleness gate
            # is the kind that teaches a reader to ignore it.
            norm = canonical

            diff = 0
            want_section = f"Section{g}"
            got_section = committed_file.get("section")
            if got_section != want_section:
                stale.append(
                    f"{f.name}: section is {got_section!r}, expected {want_section!r}"
                )
                diff += 1
            for rid, fresh_row in body.items():
                if rid not in committed:
                    stale.append(f"{f.name}: {rid} is missing from the committed file")
                    diff += 1
                elif norm(committed[rid]) != norm(fresh_row):
                    stale.append(f"{f.name}: {rid} differs from a fresh generation")
                    diff += 1
            for rid in committed:
                if rid not in body:
                    stale.append(f"{f.name}: {rid} is committed and the plan no longer lists "
                                 f"it as a fixture -- deleted, withdrawn or "
                                 f"reserved")
                    diff += 1
            state = "STALE" if diff else "current"
            print(f"  Section{g}: {len(body)}/{len(slots)} slot(s), {f.name} {state}")
        else:
            f.write_bytes(blob)
            print(f"  Section{g}: {len(body)}/{len(slots)} slot(s) written to {f.name}")
        entry = {"sha256": hashlib.sha256(blob).hexdigest(),
                 "rows_in_plan": len(want), "rows_present": len(body)}
        # Only stated when nonzero, so a group with no such rows keeps its exact committed
        # bytes.
        if len(want) != len(slots):
            entry["rows_withdrawn_or_reserved"] = len(want) - len(slots)
        manifest[f.name] = entry

    # The manifest is replaced, not merged. Every run builds every group, so an entry carried
    # over from the committed manifest could only name a file that does not ship, and
    # `--check` verifies the files that are present, not the names that are listed.
    # Sorted by file name so the byte order does not depend on iteration order.
    mf = dest / "manifest.json"
    merged: dict[str, dict] = dict(manifest)
    # The runner is named CONDITIONALLY, because this manifest ships into trees that do not
    # carry one: a single-scheme export drops the conformance crate, and a `_what` naming it
    # unconditionally would point a reader at a package their tree does not contain. What is
    # true in every tree is the generator's own `--check`.
    man = (json.dumps({"_what": "sha256 per emitted file. The conformance runner verifies "
                                "these where a tree carries one, and `gen_vectors.py --check` "
                                "re-derives every rebuildable row from the specification "
                                "either way. The manifest checks that fixtures and hashes "
                                "agree, not that the fixtures are honest: it lives in the "
                                "same tree, so whoever changes a fixture can rehash it in "
                                "the same commit. It catches an accidental or incomplete "
                                "edit. Against a deliberately replaced oracle the "
                                "protection is provenance: the committed generator, the "
                                "independent re-derivation, and the rows checked against "
                                "NIST's cases.",
                       "tier1_source": t1["sources"],
                       "files": dict(sorted(merged.items()))}, indent=2)
           + "\n").encode("utf-8")
    if check_only:
        if not mf.is_file():
            stale.append("manifest.json: absent")
        elif mf.read_bytes() != man:
            stale.append("manifest.json: differs from a fresh generation")
    else:
        mf.write_bytes(man)

    print(f"\n{emitted} vector(s) emitted")
    if skipped_rows:
        # Named, not just counted: a silently narrowed row set reads as full coverage.
        print(f"{len(skipped_rows)} plan row(s) withdrawn or reserved, not a generator's to "
              f"emit: {', '.join(skipped_rows)}")
    if missing:
        print(f"\nFAIL: {len(missing)} row(s) in the plan that this generator does not build, "
              f"and silence about a row the author will look for is the one outcome worse than "
              f"an absent vector:")
        for m in missing:
            print(f"  {m}")
        return 1
    if stale:
        print(f"\nFAIL: {len(stale)} committed row(s) or file(s) are not what the generator "
              f"produces:")
        for t in stale:
            print(f"  {t}")
        print(f"\nRegenerate with `python3 tools/gen_vectors.py` and commit the "
              "result.")
        return 1
    print("OK: every supported plan row was emitted"
          + (", and every committed file matches a fresh generation" if check_only else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
