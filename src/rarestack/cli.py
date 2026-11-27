"""Command line interface: stack, show, eval, demo and synth."""

from __future__ import annotations

import argparse
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from rarestack import __version__
from rarestack.evaluation import evaluate, load_truth, render_eval
from rarestack.ingest import IngestError, read_fleet, read_inventory
from rarestack.pipeline import analyze, analyze_with_stacks
from rarestack.report import find_stacks, render_rows, render_show
from rarestack.score import WeightsError, load_weights
from rarestack.synth import DEFAULT_SEED, generate_fleet, write_fleet


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rarestack", description="Fleet-wide persistence stacking with canonicalisation."
    )
    parser.add_argument("--version", action="version", version=f"rarestack {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("directory", type=Path, help="directory of <host>.csv autoruns listings")
        p.add_argument("--inventory", type=Path, required=True, help="asset inventory CSV")
        p.add_argument("--weights", type=Path, help="weights YAML (default: packaged weights)")

    p = sub.add_parser("stack", help="rank persistence findings across the fleet")
    common(p)
    p.add_argument("--top", type=int, default=20, help="rows to print (default 20)")
    p.add_argument("--raw", action="store_true", help="skip canonicalisation")
    p.add_argument("--full-keys", action="store_true", help="do not clip long keys")

    p = sub.add_parser("show", help="hosts, hashes and rules fired for one key")
    common(p)
    p.add_argument("key", help="canonical key, or a unique fragment of it")

    p = sub.add_parser("eval", help="ranks of planted items with and without canonicalisation")
    common(p)
    p.add_argument("--truth", type=Path, required=True, help="ground-truth JSON")

    p = sub.add_parser("demo", help="generate the synthetic fleet and run the whole analysis")
    p.add_argument("--seed", type=int, default=DEFAULT_SEED)
    p.add_argument("--top", type=int, default=10)

    p = sub.add_parser("synth", help="write the synthetic fleet to a directory")
    p.add_argument("out", type=Path)
    p.add_argument("--seed", type=int, default=DEFAULT_SEED)
    return parser


def _load(args: argparse.Namespace):
    return read_fleet(args.directory), read_inventory(args.inventory), load_weights(args.weights)


def _cmd_stack(args: argparse.Namespace) -> int:
    fleet, inventory, weights = _load(args)
    rows = analyze(fleet, inventory, canonical=not args.raw, weights=weights)
    mode = "raw" if args.raw else "canonical"
    print(f"{len(fleet)} hosts, {len(rows)} findings ({mode} keys)")
    print(render_rows(rows, args.top, full_keys=args.full_keys))
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    fleet, inventory, weights = _load(args)
    rows, stacks = analyze_with_stacks(fleet, inventory, weights=weights)
    matches = find_stacks(stacks, args.key)
    if not matches:
        print(f"no key matches {args.key!r}", file=sys.stderr)
        return 1
    if len(matches) > 1:
        print(f"{len(matches)} keys match {args.key!r}; be more specific:", file=sys.stderr)
        for s in matches[:10]:
            print(f"  {s.key.text}", file=sys.stderr)
        return 1
    stack = matches[0]
    rank_of = {r.finding.sort_id: i for i, r in enumerate(rows, start=1)}
    own = [r for r in rows if r.key == stack.key]
    print(render_show(stack, own, inventory, rank_of))
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    fleet, inventory, weights = _load(args)
    items = load_truth(args.truth)
    with_canon = analyze(fleet, inventory, canonical=True, weights=weights)
    without = analyze(fleet, inventory, canonical=False, weights=weights)
    print(render_eval(evaluate(with_canon, without, items)))
    return 0


def _cmd_synth(args: argparse.Namespace) -> int:
    fleet = generate_fleet(args.seed)
    write_fleet(fleet, args.out)
    entries = sum(len(v) for v in fleet.hosts.values())
    print(f"wrote {len(fleet.hosts)} hosts, {entries} entries to {args.out}")
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    weights = load_weights()
    with tempfile.TemporaryDirectory(prefix="rarestack-") as tmp:
        write_fleet(generate_fleet(args.seed), Path(tmp))
        fleet = read_fleet(Path(tmp) / "hosts")
        inventory = read_inventory(Path(tmp) / "inventory.csv")
        items = load_truth(Path(tmp) / "truth.json")
    entries = sum(len(v) for v in fleet.values())
    print(f"synthetic fleet (seed {args.seed}): {len(fleet)} hosts, {entries} autoruns rows")
    with_canon = analyze(fleet, inventory, canonical=True, weights=weights)
    without = analyze(fleet, inventory, canonical=False, weights=weights)
    print(f"findings: {len(with_canon)} with canonicalisation, {len(without)} without\n")
    print(render_eval(evaluate(with_canon, without, items)))
    print(f"\ntop {args.top} with canonicalisation (components sum to score)")
    print(render_rows(with_canon, args.top))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    handlers = {
        "stack": _cmd_stack,
        "show": _cmd_show,
        "eval": _cmd_eval,
        "demo": _cmd_demo,
        "synth": _cmd_synth,
    }
    try:
        return handlers[args.command](args)
    except (IngestError, WeightsError, OSError) as exc:
        print(f"rarestack: {exc}", file=sys.stderr)
        return 2
