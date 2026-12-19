"""Unit tests covering checksum repair, missing-word search and wordlist validation."""

from __future__ import annotations

import hashlib
import unittest

from app.recovery import (
    RecoveryError,
    SeedPhraseRecovery,
    WordlistError,
)


def build_wordlist() -> list:
    """Build a deterministic 2048 word list without embedding a real BIP39 table."""
    return [f"word{i:04d}" for i in range(2048)]


def entropy_to_phrase(recovery: SeedPhraseRecovery, entropy: bytes) -> str:
    """Derive a valid mnemonic from raw entropy using the public helpers."""
    indices = recovery._entropy_to_indices(entropy)
    return " ".join(recovery.word_at(i) for i in indices)


def corrupt_last_word(recovery: SeedPhraseRecovery, phrase: str) -> str:
    """Replace the final word with a different one that breaks the checksum."""
    words = phrase.split()
    original = recovery.index_of(words[-1])
    replacement = recovery.word_at((original + 1) % 2048)
    return " ".join(words[:-1] + [replacement])


class SeedPhraseRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.recovery = SeedPhraseRecovery(build_wordlist())

    def test_checksum_round_trip_and_repair(self) -> None:
        entropy = hashlib.sha256(b"offline recovery sample").digest()[:16]
        phrase = entropy_to_phrase(self.recovery, entropy)

        result = self.recovery.check(phrase)
        self.assertTrue(result.valid)
        self.assertEqual(result.word_count, 12)
        self.assertEqual(result.entropy_hex, entropy.hex())

        broken = corrupt_last_word(self.recovery, phrase)
        broken_result = self.recovery.check(broken)
        self.assertFalse(broken_result.valid)
        self.assertNotEqual(broken_result.expected_checksum, broken_result.actual_checksum)

        repaired = self.recovery.repair_checksum(broken)
        self.assertEqual(repaired.phrase(), phrase)
        self.assertEqual(repaired.entropy_hex, entropy.hex())
        self.assertTrue(self.recovery.check(repaired.phrase()).valid)

    def test_missing_word_search_returns_valid_candidate(self) -> None:
        entropy = hashlib.sha256(b"missing word sample").digest()[:16]
        phrase = entropy_to_phrase(self.recovery, entropy)
        words = phrase.split()
        target = words[5]
        damaged = " ".join(words[:5] + ["?"] + words[6:])

        candidates = self.recovery.find_missing_word(damaged)
        self.assertGreaterEqual(len(candidates), 1)
        self.assertIn(target, [c.words[5] for c in candidates])
        for candidate in candidates:
            self.assertTrue(self.recovery.check(candidate.phrase()).valid)

    def test_wordlist_validation_rejects_bad_sizes(self) -> None:
        with self.assertRaises(WordlistError):
            SeedPhraseRecovery(["alpha", "beta"])

        report = self.recovery.validate_wordlist()
        self.assertEqual(report["size"], 2048)
        self.assertEqual(report["unique"], 2048)
        self.assertTrue(report["sorted"])

        with self.assertRaises(RecoveryError):
            self.recovery.check("word0000 word0001")


if __name__ == "__main__":
    unittest.main()
