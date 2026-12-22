#!/usr/bin/env python3
"""Check that the files this tree shares with the schemeId 3 tree are unchanged copies.

    check_shared.py [--root ROOT]           compare with tools/shared_with_scheme3.json
    check_shared.py --against SCHEME3       compare file by file with a schemeId 3 checkout
    check_shared.py --update SCHEME3        copy nothing, record SCHEME3's hashes in the manifest

`crates/core`, `crates/ec`, `crates/kem` and the other paths below are copied unchanged from
the schemeId 3 repository (ERC-8441), so a wallet that uses both schemes can build one copy of
them. Exit 0 if every shared file matches, 1 if one differs or is missing, 2 on a usage error.

Files ahead of the schemeId 3 tree. The manifest's `ahead_of_scheme3` list names the shared
files this tree changed for ML-KEM-1024: the manifest records THIS tree's hash for each, so
the default check still catches any edit to them, and `--against` reports each as ahead
rather than as a failure. The schemeId 3 tree moved to ML-KEM-1024 separately, with its own
KEM files and tests, so `--against` fails on those until the two trees are brought together.
`--update` then records that tree's commit and empties the list.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = Path("tools/shared_with_scheme3.json")

# Directories are taken whole; every file under them is shared.
SHARED = (
    "crates/core",
    "crates/ec",
    "crates/kem",
    "tools/vecprim.py",
    "vectors/tier1/ml-kem-1024-acvp.json",
    "contracts",
    "harness/eip7623.py",
    "harness/evm.py",
    "harness/erc5564.py",
    "harness/announcement/deployed_bytecode.hex",
    "harness/registration/deployed_bytecode.hex",
)


def shared_files(root: Path) -> list[str]:
    out: list[str] = []
    for entry in SHARED:
        path = root / entry
        if path.is_dir():
            out += sorted(
                str(p.relative_to(root))
                for p in path.rglob("*")
                if p.is_file() and "__pycache__" not in p.parts
            )
        else:
            out.append(entry)
    return out


def digest(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def commit_of(root: Path) -> str:
    try:
        return subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def main(argv: list[str]) -> int:
    args = argv[1:]
    root, against, update = ROOT, None, None
    while args:
        flag = args.pop(0)
        if flag in ("--root", "--against", "--update") and args:
            value = Path(args.pop(0)).resolve()
            if flag == "--root":
                root = value
            elif flag == "--against":
                against = value
            else:
                update = value
        else:
            print(__doc__, file=sys.stderr)
            return 2

    try:
        manifest = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        if update is None:
            print(f"usage error: cannot read {MANIFEST}: {exc}", file=sys.stderr)
            return 2
        manifest = {}
    ahead = set(manifest.get("ahead_of_scheme3", {}).get("files", []))

    if update is not None:
        files = {f: digest(update / f) for f in shared_files(update)}
        body = {"scheme3_commit": commit_of(update), "files": files}
        (root / MANIFEST).write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
        print(f"recorded {len(files)} shared file(s) from {body['scheme3_commit']}")
        return 0

    if against is not None:
        want = {f: digest(against / f) for f in shared_files(against)}
        source = f"the schemeId 3 checkout at {against}"
    else:
        want = manifest["files"]
        source = f"{MANIFEST} (schemeId 3 commit {manifest['scheme3_commit']})"

    have = {f: digest(root / f) for f in sorted(set(want) | set(shared_files(root)))}
    differ = [f for f in have if have[f] != want.get(f)]
    # Against a schemeId 3 checkout, a file this tree is ahead on is expected to differ.
    pending = [f for f in differ if against is not None and f in ahead and have[f] is not None]
    bad = [f for f in differ if f not in pending]
    for f in pending:
        print(f"  ahead (not yet in the schemeId 3 tree): {f}")
    for f in bad:
        state = "missing here" if have[f] is None else (
            "not in the schemeId 3 set" if f not in want else "differs")
        print(f"  {state}: {f}")
    if bad:
        print(f"FAIL: {len(bad)} shared file(s) do not match {source}")
        return 1
    print(f"OK: {len(have) - len(pending)} shared file(s) match {source}")
    if against is None and ahead:
        print(f"    {len(ahead)} of them are ahead of the schemeId 3 tree, for ERC-8441's move "
              f"to ML-KEM-1024: {', '.join(sorted(ahead))}")
    if against is not None and ahead and not pending:
        print("    the schemeId 3 tree has every file this tree was ahead on: run --update")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
