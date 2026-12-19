"""Command line entry point for the offline seed phrase recovery tool."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .recovery import RecoveryError, SeedPhraseRecovery, WordlistError


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="coinbase-seed",
        description="Offline BIP39 seed phrase recovery: checksum repair, missing-word search and wordlist validation.",
    )
    parser.add_argument(
        "--wordlist",
        required=True,
        help="path to a BIP39 wordlist file (2048 words, one per line)",
    )
    parser.add_argument("--json", action="store_true", help="emit machine readable JSON")

    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="validate the checksum of a complete phrase")
    check.add_argument("phrase", help="mnemonic words separated by spaces")

    repair = sub.add_parser("repair", help="recompute the final word to fix the checksum")
    repair.add_argument("phrase", help="mnemonic words separated by spaces")

    missing = sub.add_parser("missing", help="search the wordlist for a single unknown word")
    missing.add_argument("phrase", help="mnemonic with one placeholder: ? _ * or x")

    sub.add_parser("wordlist", help="report structural facts about the loaded wordlist")
    return parser


def _emit(payload: dict, as_json: bool, lines: List[str]) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    for line in lines:
        print(line)


def run(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        recovery = SeedPhraseRecovery.from_file(Path(args.wordlist))
    except WordlistError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        if args.command == "check":
            result = recovery.check(args.phrase)
            payload = {
                "command": "check",
                "valid": result.valid,
                "word_count": result.word_count,
                "expected_checksum": result.expected_checksum,
                "actual_checksum": result.actual_checksum,
                "entropy_hex": result.entropy_hex,
            }
            _emit(payload, args.json, [result.describe(), f"entropy: {result.entropy_hex}"])
            return 0 if result.valid else 1

        if args.command == "repair":
            candidate = recovery.repair_checksum(args.phrase)
            payload = {
                "command": "repair",
                "phrase": candidate.phrase(),
                "entropy_hex": candidate.entropy_hex,
                "checksum": candidate.checksum,
            }
            _emit(payload, args.json, [candidate.phrase(), f"entropy: {candidate.entropy_hex}"])
            return 0

        if args.command == "missing":
            candidates = recovery.find_missing_word(args.phrase)
            payload = {
                "command": "missing",
                "count": len(candidates),
                "candidates": [
                    {
                        "phrase": c.phrase(),
                        "entropy_hex": c.entropy_hex,
                        "checksum": c.checksum,
                    }
                    for c in candidates
                ],
            }
            lines = [f"{len(candidates)} candidate(s)"] + [c.phrase() for c in candidates]
            _emit(payload, args.json, lines)
            return 0 if candidates else 1

        if args.command == "wordlist":
            report = recovery.validate_wordlist()
            payload = {"command": "wordlist", **report}
            lines = [f"{key}: {value}" for key, value in report.items()]
            _emit(payload, args.json, lines)
            return 0
    except RecoveryError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    parser.error(f"unknown command: {args.command}")
    return 2


def main() -> None:
    raise SystemExit(run())


if __name__ == "__main__":
    main()
