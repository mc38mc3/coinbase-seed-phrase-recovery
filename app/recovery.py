"""Offline BIP39 seed phrase recovery primitives.

The module works entirely from a caller supplied wordlist file: it never
contacts the network and never reads paths outside the ones it is given.
"""

from __future__ import annotations

import hashlib
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

WORDLIST_SIZE = 2048
VALID_WORD_COUNTS = (12, 15, 18, 21, 24)


class RecoveryError(ValueError):
    """Raised when a phrase cannot be interpreted as BIP39 input."""


class WordlistError(RecoveryError):
    """Raised when a wordlist file is unusable."""


@dataclass(frozen=True)
class ChecksumResult:
    """Outcome of validating a complete mnemonic."""

    valid: bool
    word_count: int
    expected_checksum: int
    actual_checksum: int
    entropy_hex: str

    def describe(self) -> str:
        if self.valid:
            return f"valid {self.word_count}-word mnemonic (checksum {self.actual_checksum})"
        return (
            f"invalid checksum for {self.word_count}-word mnemonic: "
            f"expected {self.expected_checksum}, found {self.actual_checksum}"
        )


@dataclass(frozen=True)
class PhraseCandidate:
    """A repaired phrase produced by a recovery routine."""

    words: Tuple[str, ...]
    entropy_hex: str
    checksum: int

    def phrase(self) -> str:
        return " ".join(self.words)


class SeedPhraseRecovery:
    """BIP39 checksum repair, missing-word search and wordlist validation."""

    def __init__(self, wordlist: Sequence[str]) -> None:
        self._words: Tuple[str, ...] = self._normalise_wordlist(wordlist)
        self._index: Dict[str, int] = {word: i for i, word in enumerate(self._words)}

    # ------------------------------------------------------------------
    # construction helpers
    # ------------------------------------------------------------------
    @classmethod
    def from_file(cls, path: Path) -> "SeedPhraseRecovery":
        """Load a wordlist from a local file (one word per line)."""
        source = Path(path)
        try:
            raw = source.read_text(encoding="utf-8")
        except OSError as exc:
            raise WordlistError(f"cannot read wordlist {source}: {exc}") from exc
        return cls(raw.splitlines())

    @staticmethod
    def _normalise_wordlist(wordlist: Sequence[str]) -> Tuple[str, ...]:
        cleaned = [
            unicodedata.normalize("NFKD", line).strip().lower()
            for line in wordlist
            if line.strip() and not line.strip().startswith("#")
        ]
        if len(cleaned) != WORDLIST_SIZE:
            raise WordlistError(
                f"wordlist must contain exactly {WORDLIST_SIZE} words, found {len(cleaned)}"
            )
        if len(set(cleaned)) != WORDLIST_SIZE:
            raise WordlistError("wordlist contains duplicate entries")
        return tuple(cleaned)

    # ------------------------------------------------------------------
    # introspection
    # ------------------------------------------------------------------
    @property
    def words(self) -> Tuple[str, ...]:
        return self._words

    def index_of(self, word: str) -> int:
        key = unicodedata.normalize("NFKD", word).strip().lower()
        if key not in self._index:
            raise RecoveryError(f"word not present in wordlist: {word!r}")
        return self._index[key]

    def word_at(self, index: int) -> str:
        if not 0 <= index < WORDLIST_SIZE:
            raise RecoveryError(f"word index out of range: {index}")
        return self._words[index]

    # ------------------------------------------------------------------
    # phrase handling
    # ------------------------------------------------------------------
    @staticmethod
    def split_phrase(phrase: str) -> List[str]:
        normalised = unicodedata.normalize("NFKD", phrase).strip().lower()
        return [part for part in normalised.replace("\n", " ").split(" ") if part]

    def validate_words(self, words: Iterable[str]) -> List[str]:
        parts = [unicodedata.normalize("NFKD", w).strip().lower() for w in words if w.strip()]
        if len(parts) not in VALID_WORD_COUNTS:
            raise RecoveryError(
                "mnemonic must contain one of "
                f"{', '.join(str(n) for n in VALID_WORD_COUNTS)} words, found {len(parts)}"
            )
        unknown = [w for w in parts if w not in self._index]
        if unknown:
            raise RecoveryError(f"unknown words: {', '.join(unknown)}")
        return parts

    def _indices_to_entropy(self, indices: Sequence[int], word_count: int) -> Tuple[bytes, int]:
        total_bits = word_count * 11
        checksum_bits = total_bits // 33
        entropy_bits = total_bits - checksum_bits
        value = 0
        for index in indices:
            value = (value << 11) | index
        checksum = value & ((1 << checksum_bits) - 1)
        entropy = (value >> checksum_bits).to_bytes(entropy_bits // 8, "big")
        return entropy, checksum

    def _entropy_to_indices(self, entropy: bytes) -> List[int]:
        digest = hashlib.sha256(entropy).digest()
        checksum_bits = len(entropy) * 8 // 32
        checksum = digest[0] >> (8 - checksum_bits) if checksum_bits else 0
        value = (int.from_bytes(entropy, "big") << checksum_bits) | checksum
        total_bits = len(entropy) * 8 + checksum_bits
        return [(value >> (total_bits - 11 * (i + 1))) & 0x7FF for i in range(total_bits // 11)]

    def expected_checksum(self, entropy: bytes) -> int:
        checksum_bits = len(entropy) * 8 // 32
        if checksum_bits == 0:
            return 0
        return hashlib.sha256(entropy).digest()[0] >> (8 - checksum_bits)

    def check(self, phrase: str) -> ChecksumResult:
        """Validate the checksum of a complete mnemonic."""
        words = self.validate_words(self.split_phrase(phrase))
        indices = [self._index[w] for w in words]
        entropy, checksum = self._indices_to_entropy(indices, len(words))
        expected = self.expected_checksum(entropy)
        return ChecksumResult(
            valid=checksum == expected,
            word_count=len(words),
            expected_checksum=expected,
            actual_checksum=checksum,
            entropy_hex=entropy.hex(),
        )

    def repair_checksum(self, phrase: str) -> PhraseCandidate:
        """Recompute the final word so the checksum matches the entropy."""
        words = self.validate_words(self.split_phrase(phrase))
        indices = [self._index[w] for w in words]
        entropy, _ = self._indices_to_entropy(indices, len(words))
        repaired = self._entropy_to_indices(entropy)
        repaired_words = tuple(self._words[i] for i in repaired)
        return PhraseCandidate(
            words=repaired_words,
            entropy_hex=entropy.hex(),
            checksum=self.expected_checksum(entropy),
        )

    def find_missing_word(self, phrase: str) -> List[PhraseCandidate]:
        """Brute force the single unknown word of a mnemonic."""
        tokens = self.split_phrase(phrase)
        gaps = [i for i, token in enumerate(tokens) if token in {"?", "_", "*", "x"}]
        if len(gaps) != 1:
            raise RecoveryError(
                f"exactly one placeholder (?, _, * or x) is required, found {len(gaps)}"
            )
        position = gaps[0]
        if len(tokens) not in VALID_WORD_COUNTS:
            raise RecoveryError(
                f"mnemonic must contain one of {VALID_WORD_COUNTS} words, found {len(tokens)}"
            )
        known = [t for i, t in enumerate(tokens) if i != position]
        unknown = [w for w in known if w not in self._index]
        if unknown:
            raise RecoveryError(f"unknown words: {', '.join(unknown)}")
        known_indices = [self._index[w] for w in known]
        candidates: List[PhraseCandidate] = []
        for guess in range(WORDLIST_SIZE):
            indices = known_indices[:position] + [guess] + known_indices[position:]
            entropy, checksum = self._indices_to_entropy(indices, len(tokens))
            expected = self.expected_checksum(entropy)
            if checksum == expected:
                candidates.append(
                    PhraseCandidate(
                        words=tuple(self._words[i] for i in indices),
                        entropy_hex=entropy.hex(),
                        checksum=checksum,
                    )
                )
        return candidates

    def validate_wordlist(self) -> Dict[str, object]:
        """Report structural facts about the loaded wordlist."""
        lengths = sorted({len(word) for word in self._words})
        prefixes = {word[:4] for word in self._words}
        return {
            "size": len(self._words),
            "unique": len(self._index),
            "min_length": lengths[0],
            "max_length": lengths[-1],
            "distinct_prefixes": len(prefixes),
            "sorted": list(self._words) == sorted(self._words),
        }
