#!/usr/bin/env python3
"""Measure production channel scanning and blob announcement gas."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCANNERS = ("fresh", "reference", "indexed")
sys.path.insert(0, str(ROOT))


def command(args, **kwargs):
    return subprocess.run(
        list(map(str, args)), cwd=ROOT, check=True, text=True, **kwargs
    )


def environment():
    paths = [
        HERE / "Cargo.toml",
        HERE / "Cargo.lock",
        HERE / "bench.py",
        HERE / "measure_blob.py",
        ROOT / "Cargo.lock",
    ]
    paths.extend((HERE / "src").rglob("*.rs"))
    paths.extend((HERE / "blob/src").rglob("*.rs"))
    paths.extend([HERE / "blob/Cargo.toml", HERE / "blob/Cargo.lock"])
    paths.extend((ROOT / "harness").glob("*.py"))
    paths.append(ROOT / "tools/derive_sizes.py")
    paths.append(ROOT / "crates/channel/examples/emit_channel_json.rs")
    for crate in (ROOT / "crates").iterdir():
        if crate.is_dir():
            paths.append(crate / "Cargo.toml")
            paths.extend((crate / "src").rglob("*.rs"))
    revision = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True
    )
    return dict(
        platform=platform.platform(),
        python=sys.version,
        rustc=command(["rustc", "--version"], capture_output=True).stdout.strip(),
        compiler_profile="release",
        rustflags=os.environ.get("RUSTFLAGS"),
        cpu=next(
            (
                line.split(":", 1)[1].strip()
                for line in Path("/proc/cpuinfo").read_text().splitlines()
                if line.startswith("model name")
            ),
            None,
        ),
        affinity=sorted(os.sched_getaffinity(0)),
        revision=revision.stdout.strip() if revision.returncode == 0 else None,
        sources={
            str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(set(paths))
        },
    )


def write_report(path, report):
    path = path.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(report, stream, indent=2)
            stream.write("\n")
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    print(path)


def scan(args):
    target = HERE / "target" / ("memory" if args.memory else "scanner")
    build = [
        "cargo",
        "build",
        "--release",
        "--locked",
        "--offline",
        "--manifest-path",
        HERE / "Cargo.toml",
        "--target-dir",
        target,
    ]
    if args.memory:
        build += ["--features", "allocation-audit"]
    command(build)
    runs = []
    for trial in range(args.trials):
        for scanner in (
            args.scanners[trial % len(args.scanners) :]
            + args.scanners[: trial % len(args.scanners)]
        ):
            call = [
                "taskset",
                "-c",
                min(os.sched_getaffinity(0)),
                target / "release/channel-reuse",
                "--scanner",
                scanner,
                "--relationships",
                args.relationships,
                "--payments",
                args.payments,
                "--unrelated",
                args.unrelated,
                "--trial",
                trial,
            ]
            if args.memory:
                call.append("--memory")
            runs.append(json.loads(command(call, capture_output=True).stdout))
    output = args.output or HERE / "results" / (
        "memory.json" if args.memory else "scanner.json"
    )
    write_report(output, dict(environment=environment(), runs=runs))


def check():
    command(
        [
            sys.executable,
            "-B",
            "-m",
            "unittest",
            "discover",
            "-s",
            HERE,
            "-p",
            "test_*.py",
        ]
    )
    command(
        ["cargo", "test", "--workspace", "--release", "--locked", "--offline", "--lib"]
    )
    for manifest in (HERE / "Cargo.toml", HERE / "blob/Cargo.toml"):
        command(
            [
                "cargo",
                "test",
                "--release",
                "--locked",
                "--offline",
                "--manifest-path",
                manifest,
            ]
        )
        command(["cargo", "fmt", "--manifest-path", manifest, "--", "--check"])
        command(
            [
                "cargo",
                "clippy",
                "--locked",
                "--offline",
                "--all-targets",
                "--manifest-path",
                manifest,
                "--",
                "-D",
                "warnings",
            ]
        )
    command(
        [
            "cargo",
            "test",
            "--release",
            "--locked",
            "--offline",
            "--manifest-path",
            HERE / "Cargo.toml",
            "--features",
            "allocation-audit",
            "--lib",
            "memory::tests",
            "--",
            "--ignored",
            "--test-threads=1",
        ]
    )
    command(
        [
            "cargo",
            "clippy",
            "--locked",
            "--offline",
            "--all-targets",
            "--manifest-path",
            HERE / "Cargo.toml",
            "--features",
            "allocation-audit",
            "--",
            "-D",
            "warnings",
        ]
    )


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="Run production library and harness regressions")
    scanner = sub.add_parser(
        "scan", help="Measure steady-state scanning or allocations"
    )
    scanner.add_argument(
        "--scanners", nargs="+", choices=SCANNERS, default=list(SCANNERS)
    )
    scanner.add_argument("--relationships", type=positive, default=128)
    scanner.add_argument("--payments", type=positive, default=64)
    scanner.add_argument("--unrelated", type=int, default=1)
    scanner.add_argument("--trials", type=positive, default=3)
    scanner.add_argument("--memory", action="store_true")
    scanner.add_argument("--output", type=Path)
    blob = sub.add_parser("blob", help="Measure real local blob announcements")
    blob.add_argument(
        "--fork",
        choices=("prague", "bpo2"),
        default="bpo2",
        help="Ethereum hardfork on local Anvil; BPO2 means Blob Parameter Only 2",
    )
    blob.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if args.command == "scan" and (
        args.unrelated < 0 or len(set(args.scanners)) != len(args.scanners)
    ):
        parser.error("unrelated must be nonnegative and scanners must be distinct")
    return args


def main(argv=None):
    args = arguments(argv)
    if args.command == "check":
        check()
    elif args.command == "scan":
        scan(args)
    else:
        from measure_blob import measure

        result = measure(args.fork)
        result["environment"] = environment()
        write_report(args.output or HERE / f"results/blob-{args.fork}.json", result)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
