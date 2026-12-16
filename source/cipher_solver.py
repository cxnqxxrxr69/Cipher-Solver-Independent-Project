#!/usr/bin/env python3
"""
cipher_solver.py - Modular, standard-library-only multi-step cipher & encoding solver.

Uses beam search with heuristic English/structural scoring over a modular registry
of byte-level encodings, unkeyed classical ciphers, byte arithmetic transforms, and
wordlist-driven keyed ciphers.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import math
import string
import sys
import urllib.parse
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# Language Statistics & Built-in Wordlist (English)
# ---------------------------------------------------------------------------

ENGLISH_FREQ: Dict[str, float] = {
    "a": 0.08167, "b": 0.01492, "c": 0.02782, "d": 0.04253, "e": 0.12702,
    "f": 0.02228, "g": 0.02015, "h": 0.06094, "i": 0.06966, "j": 0.00153,
    "k": 0.00772, "l": 0.04025, "m": 0.02406, "n": 0.06749, "o": 0.07507,
    "p": 0.01929, "q": 0.00095, "r": 0.05987, "s": 0.06327, "t": 0.09056,
    "u": 0.02758, "v": 0.00978, "w": 0.02360, "x": 0.00150, "y": 0.01974,
    "z": 0.00074,
}
ENGLISH_FREQ_VEC: Tuple[float, ...] = tuple(ENGLISH_FREQ[c] for c in string.ascii_lowercase)
ENGLISH_FREQ_NORM: float = math.sqrt(sum(v * v for v in ENGLISH_FREQ_VEC))
ENGLISH_SORTED_FREQ_VEC: Tuple[float, ...] = tuple(sorted(ENGLISH_FREQ_VEC, reverse=True))

# Top English bigrams and trigrams with relative weights
COMMON_BIGRAMS: Dict[str, float] = {
    "th": 3.56, "he": 3.07, "in": 2.43, "er": 2.05, "an": 1.99, "re": 1.85,
    "on": 1.76, "at": 1.49, "en": 1.45, "nd": 1.35, "ti": 1.34, "es": 1.34,
    "or": 1.28, "te": 1.20, "of": 1.17, "ed": 1.17, "is": 1.13, "it": 1.12,
    "al": 1.09, "ar": 1.07, "st": 1.05, "to": 1.04, "nt": 1.04, "ng": 0.95,
    "se": 0.93, "ha": 0.93, "as": 0.87, "ou": 0.87, "io": 0.83, "le": 0.83,
    "ve": 0.83, "co": 0.79, "me": 0.79, "de": 0.76, "hi": 0.76, "ri": 0.73,
    "ro": 0.73, "ic": 0.70, "ne": 0.69, "ea": 0.69, "ra": 0.69, "ce": 0.65,
    "li": 0.62, "ch": 0.60, "ll": 0.58, "be": 0.58, "ma": 0.57, "si": 0.55,
    "om": 0.55, "ur": 0.54, "us": 0.52, "ca": 0.52, "el": 0.51, "ta": 0.50,
    "la": 0.50, "di": 0.49, "fo": 0.49, "ho": 0.48, "pe": 0.48, "ec": 0.47,
    "yo": 0.45, "wh": 0.45, "un": 0.44, "so": 0.43, "no": 0.43, "ge": 0.42,
}

COMMON_TRIGRAMS: Dict[str, float] = {
    "the": 1.81, "and": 0.73, "ing": 0.72, "ion": 0.42, "tio": 0.38, "ent": 0.38,
    "ati": 0.36, "for": 0.34, "her": 0.31, "ter": 0.30, "hat": 0.29, "tha": 0.28,
    "ere": 0.28, "ate": 0.27, "his": 0.26, "con": 0.26, "res": 0.25, "ver": 0.25,
    "all": 0.24, "ons": 0.24, "nce": 0.23, "men": 0.23, "ith": 0.22, "ted": 0.22,
    "ers": 0.22, "pro": 0.22, "thi": 0.22, "wit": 0.21, "are": 0.21, "ess": 0.20,
    "not": 0.20, "ive": 0.20, "was": 0.19, "ect": 0.19, "rea": 0.19, "com": 0.19,
    "eve": 0.18, "per": 0.18, "int": 0.18, "est": 0.18, "one": 0.18, "you": 0.18,
    "use": 0.17, "sec": 0.16, "ret": 0.16, "ima": 0.15, "gin": 0.15, "hav": 0.15,
}

# Built-in common English words & puzzle clues used for both scoring and keyed ciphers
BUILTIN_WORDS: Tuple[str, ...] = (
    # Core high-frequency words
    "the", "be", "to", "of", "and", "a", "in", "that", "have", "i",
    "it", "for", "not", "on", "with", "he", "as", "you", "do", "at",
    "this", "but", "his", "by", "from", "they", "we", "say", "her", "she",
    "or", "an", "will", "my", "one", "all", "would", "there", "their", "what",
    "so", "up", "out", "if", "about", "who", "get", "which", "go", "me",
    "when", "make", "can", "like", "time", "no", "just", "him", "know", "take",
    "people", "into", "year", "your", "good", "some", "could", "them", "see", "other",
    "than", "then", "now", "look", "only", "come", "its", "over", "think", "also",
    "back", "after", "use", "two", "how", "our", "work", "first", "well", "way",
    "even", "new", "want", "because", "any", "these", "give", "day", "most", "us",
    "is", "are", "was", "were", "been", "being", "has", "had", "did", "does",
    "used", "using", "having", "made", "found", "called", "said", "told", "asked",
    # Common nouns, verbs, adjectives & puzzle/crypto clues
    "secret", "cipher", "code", "key", "password", "passphrase", "hidden", "message",
    "flag", "clue", "puzzle", "crypto", "cryptography", "decode", "encode", "decrypt",
    "encrypt", "plaintext", "ciphertext", "vigenere", "vignere", "caesar", "atbash",
    "beaufort", "autokey", "playfair", "columnar", "railfence", "bacon", "baconian",
    "affine", "qwerty", "keyboard", "base64", "hex", "binary", "ascii", "reverse",
    "hello", "world", "test", "demo", "sample", "example", "python", "solver",
    "alpha", "beta", "gamma", "delta", "omega", "sigma", "theta", "phoenix",
    "shadow", "ghost", "dragon", "wizard", "magic", "knight", "queen", "king",
    "castle", "forest", "ocean", "river", "mountain", "silver", "golden", "crystal",
    "light", "dark", "night", "star", "moon", "sun", "fire", "water", "earth", "wind",
    "heart", "mind", "soul", "dream", "hope", "love", "hate", "crush", "guy", "girl",
    "friend", "person", "human", "imagine", "dreaming", "feeling", "thinking", "real",
    "true", "false", "open", "close", "lock", "unlock", "door", "window", "mirror",
    "answer", "question", "problem", "solution", "matrix", "vector", "signal", "noise",
    "pansexual", "bisexual", "asexual", "rainbow", "pride", "identity", "spectrum",
    "orange", "purple", "yellow", "green", "blue", "red", "black", "white",
    "apple", "banana", "cherry", "lemon", "mango", "peach", "grape", "melon",
    "winter", "summer", "spring", "autumn", "monday", "friday", "sunday",
    "gemini", "apollo", "athena", "hermes", "enigma", "turing", "shannon", "euler",
    "freedom", "justice", "silence", "whisper", "echo", "spark", "flame", "storm",
    "thunder", "cosmos", "galaxy", "nebula", "quantum", "photon", "neutron", "proton",
    "program", "script", "module", "string", "bytes", "integer", "number", "letter",
    "word", "sentence", "phrase", "story", "legend", "myth", "truth", "lie",
    "great", "small", "large", "short", "long", "high", "low", "fast", "slow",
    "early", "late", "young", "old", "right", "left", "wrong", "best", "better",
    "never", "always", "often", "sometimes", "maybe", "perhaps", "really", "very",
    "much", "many", "more", "less", "few", "every", "each", "both", "such", "own",
    "same", "different", "next", "last", "second", "third", "final", "start", "end",
    "begin", "keep", "hold", "turn", "move", "play", "run", "walk", "read", "write",
    "speak", "hear", "feel", "try", "help", "show", "mean", "need", "seem", "leave",
    "put", "set", "bring", "follow", "send", "change", "check", "find", "search",
    "place", "home", "house", "room", "city", "world", "life", "hand", "eye", "head",
    "name", "part", "point", "fact", "case", "week", "year", "thing", "man", "woman",
)


# ---------------------------------------------------------------------------
# Core State & Registry Data Structures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TransformStep:
    """Represents a single applied transform step and its parameter/key."""
    name: str
    detail: str = ""

    def format(self) -> str:
        return f"{self.name}({self.detail})" if self.detail else self.name


@dataclass
class CipherState:
    """
    Search state separating raw bytes from UTF-8 text safely.

    `text` is populated only when `raw` decodes cleanly as UTF-8.
    `is_byte_output` tracks whether this state was produced by a byte-level
    decoding/transform so byte-arithmetic sweeps (XOR / modular add) apply cleanly.
    """
    raw: bytes
    text: Optional[str]
    steps: Tuple[TransformStep, ...] = ()
    is_byte_output: bool = False
    score: float = 0.0

    @classmethod
    def from_text(
        cls,
        text: str,
        steps: Tuple[TransformStep, ...] = (),
        is_byte_output: bool = False,
    ) -> "CipherState":
        return cls(
            raw=text.encode("utf-8"),
            text=text,
            steps=steps,
            is_byte_output=is_byte_output,
        )

    @classmethod
    def from_bytes(
        cls,
        raw: bytes,
        steps: Tuple[TransformStep, ...] = (),
        is_byte_output: bool = True,
    ) -> "CipherState":
        try:
            decoded = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            decoded = None
        return cls(
            raw=raw,
            text=decoded,
            steps=steps,
            is_byte_output=is_byte_output,
        )

    def chain_str(self) -> str:
        if not self.steps:
            return "<input>"
        return " -> ".join(step.format() for step in self.steps)

    def display_output(self) -> str:
        if self.text is not None:
            # Show cleanly if printable, else escape control characters
            if all(32 <= ord(c) < 127 or c in "\n\r\t" for c in self.text):
                return self.text
            return repr(self.text)
        return f"<bytes len={len(self.raw)}: {self.raw!r}>"


@dataclass
class TransformSpec:
    """Plugin descriptor for a registered transform."""
    name: str
    category: str  # "encoding", "unkeyed", "keyed"
    accepts_text: bool
    accepts_bytes: bool
    fn: Callable[[CipherState, "SolverContext"], Iterable[CipherState]]


class TransformRegistry:
    """Modular registry of decoding and deciphering plugins."""

    def __init__(self) -> None:
        self._transforms: Dict[str, TransformSpec] = {}

    def register(
        self,
        name: str,
        category: str,
        accepts_text: bool = True,
        accepts_bytes: bool = False,
    ) -> Callable[[Callable[[CipherState, "SolverContext"], Iterable[CipherState]]], Callable[[CipherState, "SolverContext"], Iterable[CipherState]]]:
        def decorator(
            fn: Callable[[CipherState, "SolverContext"], Iterable[CipherState]],
        ) -> Callable[[CipherState, "SolverContext"], Iterable[CipherState]]:
            self._transforms[name] = TransformSpec(
                name=name,
                category=category,
                accepts_text=accepts_text,
                accepts_bytes=accepts_bytes,
                fn=fn,
            )
            return fn
        return decorator

    def all_transforms(self) -> List[TransformSpec]:
        return list(self._transforms.values())

    def names(self) -> List[str]:
        return list(self._transforms.keys())


REGISTRY = TransformRegistry()


# ---------------------------------------------------------------------------
# Solver Context (Wordlists & Precomputed Tables)
# ---------------------------------------------------------------------------

class SolverContext:
    """Holds candidate keys, scoring dictionary, and language configuration."""

    def __init__(self, lang: str = "en", wordlist_path: Optional[str] = None) -> None:
        self.lang = lang
        self.scoring_words: set[str] = set(BUILTIN_WORDS)
        self.candidate_keys: List[str] = []
        seen_keys: set[str] = set()

        def add_key(raw_word: str) -> None:
            w = raw_word.strip()
            if not w or w.startswith("#"):
                return
            low = w.lower()
            if low not in seen_keys:
                seen_keys.add(low)
                self.candidate_keys.append(low)
            if low.isalpha():
                self.scoring_words.add(low)

        if wordlist_path:
            path = Path(wordlist_path)
            if not path.is_file():
                raise FileNotFoundError(f"Wordlist file not found: {wordlist_path}")
            with path.open("r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    for token in line.strip().split():
                        add_key(token)

        for w in BUILTIN_WORDS:
            add_key(w)

        # Precompute normalized alpha-only keys (len >= 2) for classical keyed ciphers
        self.alpha_keys: List[str] = []
        seen_alpha: set[str] = set()
        for k in self.candidate_keys:
            ak = "".join(ch for ch in k if "a" <= ch <= "z")
            if len(ak) >= 2 and ak not in seen_alpha:
                seen_alpha.add(ak)
                self.alpha_keys.append(ak)

        # Precompute transposition keys (len 2..12)
        self.transposition_keys: List[Tuple[str, Tuple[int, ...]]] = []
        seen_orders: set[Tuple[int, ...]] = set()
        for k in self.candidate_keys:
            if 2 <= len(k) <= 12:
                # Rank characters alphabetically, breaking ties left-to-right
                indexed = sorted(range(len(k)), key=lambda i: (k[i], i))
                order = [0] * len(k)
                for rank, orig_idx in enumerate(indexed):
                    order[orig_idx] = rank
                order_tup = tuple(order)
                if order_tup not in seen_orders and order_tup != tuple(range(len(k))):
                    seen_orders.add(order_tup)
                    self.transposition_keys.append((k, order_tup))

        self.scorer = TextScorer(self.scoring_words)


# ---------------------------------------------------------------------------
# Heuristic Scorer
# ---------------------------------------------------------------------------

_HEX_CHARS = set(string.hexdigits)
_PRINTABLE_BYTES = bytes(list(range(32, 127)) + [9, 10, 13])
_NON_ALPHA_KEEP_LOWER: Dict[int, Optional[int]] = {
    i: (i if 97 <= i <= 122 else (i + 32 if 65 <= i <= 90 else None))
    for i in range(128)
}
_SPACE_BOUNDARY_BIGRAMS = frozenset({
    " t", " a", " i", " o", " s", " w", " h", " f", " c", " m",
    "e ", "s ", "d ", "t ", "n ", "y ", "r ", "g ", "a ",
})


def _byte_ioc(data: bytes) -> float:
    n = len(data)
    if n < 2:
        return 0.0
    counts = Counter(data)
    num = sum(c * (c - 1) for c in counts.values())
    return num / (n * (n - 1))


def _letter_ioc(letters: str) -> float:
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    num = sum(c * (c - 1) for c in counts.values())
    return num / (n * (n - 1))


def _is_printable_ascii_bytes(data: bytes, min_ratio: float = 0.88) -> bool:
    n = len(data)
    if n == 0:
        return False
    non_print = len(data.translate(None, _PRINTABLE_BYTES))
    return ((n - non_print) / n) >= min_ratio


class TextScorer:
    """Scores candidate CipherStates using English & structural heuristics."""

    def __init__(self, words: set[str]) -> None:
        self.words = words
        self.max_word_len = min(max((len(w) for w in words), default=12), 18)

    def score(self, state: CipherState) -> float:
        raw = state.raw
        if not raw:
            return -100.0

        # Parsimony penalty so shorter exact chains beat redundant post-transforms
        parsimony = -1.5 * len(state.steps)

        # Non-UTF-8 raw bytes: score by byte IoC so XOR/mod-add candidates survive beam pruning
        # against Base64/random noise, while staying below valid printable UTF-8 text.
        if state.text is None:
            ioc = _byte_ioc(raw) if len(raw) >= 8 else 0.0
            ioc_bonus = min(82.0, max(0.0, (ioc - 0.032) * 2300.0))
            return 8.0 + ioc_bonus + parsimony

        text = state.text
        n = len(text)
        if text.isascii():
            non_print = len(raw.translate(None, _PRINTABLE_BYTES))
            printable_ratio = (n - non_print) / n
        else:
            printable = sum(1 for ch in text if 32 <= ord(ch) < 127 or ch in "\n\r\t")
            printable_ratio = printable / n

        if printable_ratio < 0.80:
            ioc = _byte_ioc(raw) if len(raw) >= 8 else 0.0
            ioc_bonus = min(78.0, max(0.0, (ioc - 0.032) * 2100.0))
            return 5.0 * printable_ratio + ioc_bonus + parsimony

        total = 20.0 * printable_ratio + parsimony

        if text.isascii():
            letters = text.translate(_NON_ALPHA_KEEP_LOWER)
        else:
            letters = "".join(ch.lower() for ch in text if ("a" <= ch <= "z") or ("A" <= ch <= "Z"))
        num_letters = len(letters)

        if num_letters == 0:
            return total - 15.0

        # Penalize noisy symbols or Base64-like digit/letter interleaving
        if text.isascii():
            weird = sum(1 for ch in text if not (ch.isalnum() or ch == " " or ch in ".,!?;:'\"-()\n\t"))
            clean_ratio = (n - weird) / n
            digit_cnt = sum(1 for ch in text if "0" <= ch <= "9")
        else:
            weird = sum(1 for ch in text if not (ch.isalnum() or ch.isspace() or ch in ".,!?;:'\"-()"))
            clean_ratio = (n - weird) / n
            digit_cnt = sum(1 for ch in text if ch.isdigit())
        total += 10.0 * clean_ratio

        alpha_density = min(1.0, (num_letters / n) / 0.75)
        if digit_cnt > 0 and " " not in text:
            total -= 18.0 + 20.0 * (digit_cnt / n)
        elif digit_cnt > 0 and (num_letters / n) < 0.78:
            total -= 24.0 * (digit_cnt / n)

        # 1. Letter frequency cosine similarity (both unshifted & sorted-monoalphabetic)
        lcounts = Counter(letters)
        dot = 0.0
        sq_sum = 0
        for idx, ch in enumerate(_LOWER):
            c = lcounts.get(ch, 0)
            if c:
                dot += c * ENGLISH_FREQ_VEC[idx]
                sq_sum += c * c
        norm = math.sqrt(sq_sum)
        cos_sim = dot / (norm * ENGLISH_FREQ_NORM) if norm > 0 else 0.0
        total += 32.0 * cos_sim * alpha_density

        sorted_counts = sorted(lcounts.values(), reverse=True)
        sorted_dot = sum(c * ENGLISH_SORTED_FREQ_VEC[i] for i, c in enumerate(sorted_counts))
        sorted_cos = sorted_dot / (norm * ENGLISH_FREQ_NORM) if norm > 0 else 0.0
        total += 26.0 * sorted_cos * alpha_density

        # Vowel ratio sanity (skip harsh penalty on high-IoC alpha intermediates like Caesar)
        vowels = lcounts["a"] + lcounts["e"] + lcounts["i"] + lcounts["o"] + lcounts["u"]
        vowel_ratio = vowels / num_letters
        if 0.25 <= vowel_ratio <= 0.52:
            total += 6.0 * alpha_density
        elif (vowel_ratio < 0.12 or vowel_ratio > 0.72) and sorted_cos < 0.85:
            total -= 10.0

        # Natural casing & mixed-case chaos heuristic
        if num_letters >= 4:
            upper_cnt = sum(1 for ch in text if "A" <= ch <= "Z")
            lower_cnt = num_letters - upper_cnt
            if text[0].isupper() and lower_cnt > upper_cnt:
                total += 3.0
            elif text[0].islower() and upper_cnt > lower_cnt * 2:
                total -= 4.0
            # Penalize erratic Base64-like case switching inside words (e.g. "aBcDeFg")
            if upper_cnt > 0 and lower_cnt > 0:
                switches = sum(
                    1 for i in range(n - 1)
                    if text[i].isalpha() and text[i + 1].isalpha() and (text[i].isupper() != text[i + 1].isupper())
                )
                if switches / num_letters > 0.18:
                    total -= min(30.0, (switches / num_letters) * 60.0)

        # Clean alphabetic word-spacing structure (helps classical monoalphabetic intermediates)
        if " " in text and digit_cnt == 0 and weird == 0:
            raw_toks = [tok for tok in text.split(" ") if tok]
            if len(raw_toks) >= 2:
                avg_wlen = sum(len(tok) for tok in raw_toks) / len(raw_toks)
                if 2.0 <= avg_wlen <= 9.0:
                    total += 12.0

        # 2. Bigram & Trigram scores
        avg_bg = 0.0
        if num_letters >= 2:
            bg_score = 0.0
            get_bg = COMMON_BIGRAMS.get
            for i in range(num_letters - 1):
                w = get_bg(letters[i : i + 2])
                if w:
                    bg_score += w
            avg_bg = bg_score / (num_letters - 1)
            total += min(30.0, avg_bg * 18.0) * alpha_density

        if num_letters >= 3:
            tg_score = 0.0
            get_tg = COMMON_TRIGRAMS.get
            for i in range(num_letters - 2):
                w = get_tg(letters[i : i + 3])
                if w:
                    tg_score += w
            total += min(25.0, (tg_score / (num_letters - 2)) * 42.0) * alpha_density

        # Space-boundary bigram check for word-order quality
        if " " in text and n >= 4:
            low_t = text.lower()
            sb_hits = sum(1 for i in range(n - 1) if low_t[i : i + 2] in _SPACE_BOUNDARY_BIGRAMS)
            total += min(8.0, (sb_hits / (n - 1)) * 20.0)

        # 3. Dictionary word hits (space-delimited AND spaceless DP coverage)
        word_score = 0.0
        if " " in text:
            tokens = [tok.translate(_NON_ALPHA_KEEP_LOWER) if tok.isascii() else "".join(c for c in tok.lower() if "a" <= c <= "z") for tok in text.split()]
            tokens = [t for t in tokens if t]
            if len(tokens) >= 2:
                matched_chars = 0
                for tok in tokens:
                    if tok in self.words:
                        matched_chars += len(tok)
                        if len(tok) >= 3:
                            word_score += 4.0 + len(tok) * 1.2
                        else:
                            word_score += 1.5
                word_score += 55.0 * (matched_chars / num_letters)
        elif num_letters >= 4 and (avg_bg >= 0.22 or cos_sim >= 0.72):
            # No spaces: DP longest-quality word segmentation (only when letter stats are plausible)
            L = num_letters
            dp = [0.0] * (L + 1)
            words_set = self.words
            max_w = self.max_word_len
            for i in range(L):
                if dp[i] > dp[i + 1]:
                    dp[i + 1] = dp[i]
                max_j = min(L, i + max_w)
                for j in range(i + 2, max_j + 1):
                    if letters[i:j] in words_set:
                        wlen = j - i
                        gain = (wlen * wlen) if wlen >= 3 else 0.5
                        if dp[i] + gain > dp[j]:
                            dp[j] = dp[i] + gain
            word_score += min(65.0, (dp[L] / L) * 12.0)

        total += min(85.0, word_score)

        # 4. Index of Coincidence (helps intermediate monoalphabetic / transposition states)
        if num_letters >= 6:
            num_ioc = sum(c * (c - 1) for c in lcounts.values())
            ioc = num_ioc / (num_letters * (num_letters - 1))
            total += max(0.0, 22.0 * (1.0 - abs(ioc - 0.0667) / 0.04))

        # 5. Structural encoding-readiness bonus for un-decoded representations
        if word_score < 12.0:
            total += self._encoding_readiness_bonus(text)

        return total

    def _encoding_readiness_bonus(self, text: str) -> float:
        s = "".join(text.split()) if (" " in text or "\n" in text or "\t" in text) else text
        slen = len(s)
        if slen < 4:
            return 0.0

        chars = set(s)

        # Check Hex readiness
        if slen >= 8 and slen % 2 == 0 and chars <= _HEX_CHARS:
            try:
                raw = bytes.fromhex(s)
                if _is_printable_ascii_bytes(raw, 0.90):
                    return 28.0
                if _byte_ioc(raw) > 0.052:
                    return 18.0
            except ValueError:
                pass

        # Check Binary readiness
        if slen >= 14 and chars <= {"0", "1"} and (slen % 8 == 0 or slen % 7 == 0):
            return 25.0

        # Check Base64 / Base64URL readiness
        if slen >= 8 and slen % 4 != 1:
            is_b64 = chars <= _B64_CHARS
            is_b64u = (not is_b64) and (chars <= _B64U_CHARS)
            if is_b64 or is_b64u:
                padded = s + ("=" * ((4 - slen % 4) % 4))
                try:
                    raw = base64.urlsafe_b64decode(padded) if is_b64u else base64.b64decode(padded, validate=True)
                    if raw:
                        if _is_printable_ascii_bytes(raw, 0.92):
                            return 32.0
                        if _byte_ioc(raw) > 0.052:
                            return 18.0
                except (binascii.Error, ValueError):
                    pass

        # Check Base32 readiness
        if slen >= 8 and slen % 8 in (0, 2, 4, 5, 7) and (s.isupper() or s.islower()):
            su = s.upper()
            if set(su) <= _B32_CHARS:
                padded = su + ("=" * ((8 - slen % 8) % 8))
                try:
                    raw = base64.b32decode(padded, casefold=False)
                    if raw and _is_printable_ascii_bytes(raw, 0.90):
                        return 26.0
                except (binascii.Error, ValueError):
                    pass

        # Check URL-encoded readiness
        if "%" in text:
            try:
                raw = urllib.parse.unquote_to_bytes(text)
                if raw != text.encode("utf-8") and _is_printable_ascii_bytes(raw, 0.90):
                    return 26.0
            except Exception:
                pass

        return 0.0


# ---------------------------------------------------------------------------
# Precomputed Translation Tables & Cipher Helpers
# ---------------------------------------------------------------------------

_LOWER = string.ascii_lowercase
_UPPER = string.ascii_uppercase

# Caesar tables for shifts 1..25 (decrypting: shift backward by k)
_CAESAR_TABLES: List[Tuple[int, Dict[int, int]]] = []
for _k in range(1, 26):
    _trans = str.maketrans(
        _LOWER + _UPPER,
        _LOWER[-_k:] + _LOWER[:-_k] + _UPPER[-_k:] + _UPPER[:-_k],
    )
    _CAESAR_TABLES.append((_k, _trans))

# Atbash table
_ATBASH_TABLE: Dict[int, int] = str.maketrans(
    _LOWER + _UPPER,
    _LOWER[::-1] + _UPPER[::-1],
)

# Affine tables for all valid (a, b) with gcd(a, 26) == 1 and a != 1
_AFFINE_TABLES: List[Tuple[int, int, Dict[int, int]]] = []
for _a in range(3, 26, 2):
    if math.gcd(_a, 26) != 1:
        continue
    _a_inv = pow(_a, -1, 26)
    for _b in range(26):
        if _a == 25 and _b == 25:
            # Same as Atbash; skip duplicate
            continue
        _dec_lower = "".join(chr((_a_inv * (i - _b) % 26) + 97) for i in range(26))
        _dec_upper = _dec_lower.upper()
        _AFFINE_TABLES.append((_a, _b, str.maketrans(_LOWER + _UPPER, _dec_lower + _dec_upper)))

# Single-byte XOR and modular-add byte translation tables (1..255)
_XOR_TABLES: List[Tuple[int, bytes]] = [
    (k, bytes(b ^ k for b in range(256))) for k in range(1, 256)
]
_MOD_SUB_TABLES: List[Tuple[int, bytes]] = [
    (k, bytes((b - k) % 256 for b in range(256))) for k in range(1, 256)
]

# QWERTY keyboard shift tables
def _build_qwerty_tables() -> List[Tuple[str, Dict[int, int]]]:
    tables: List[Tuple[str, Dict[int, int]]] = []
    alpha_rows = ["qwertyuiop", "asdfghjkl", "zxcvbnm"]
    full_rows = ["1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./"]

    def make_row_shift(rows: Sequence[str], step: int, wrap: bool) -> Dict[int, int]:
        src, dst = [], []
        for row in rows:
            n = len(row)
            for i, ch in enumerate(row):
                ni = (i + step) % n if wrap else (i + step)
                if 0 <= ni < n:
                    src.append(ch)
                    dst.append(row[ni])
                    if ch.isalpha():
                        src.append(ch.upper())
                        dst.append(row[ni].upper())
        return str.maketrans("".join(src), "".join(dst))

    tables.append(("left_1", make_row_shift(alpha_rows, -1, True)))
    tables.append(("right_1", make_row_shift(alpha_rows, 1, True)))
    tables.append(("left_2", make_row_shift(alpha_rows, -2, True)))
    tables.append(("right_2", make_row_shift(alpha_rows, 2, True)))
    tables.append(("full_left", make_row_shift(full_rows, -1, False)))
    tables.append(("full_right", make_row_shift(full_rows, 1, False)))

    # Vertical adjacent key shifts (up / down) on US QWERTY staggered layout
    up_pairs = [
        ("q", "1"), ("w", "2"), ("e", "3"), ("r", "4"), ("t", "5"),
        ("y", "6"), ("u", "7"), ("i", "8"), ("o", "9"), ("p", "0"),
        ("a", "q"), ("s", "w"), ("d", "e"), ("f", "r"), ("g", "t"),
        ("h", "y"), ("j", "u"), ("k", "i"), ("l", "o"), (";", "p"),
        ("z", "a"), ("x", "s"), ("c", "d"), ("v", "f"), ("b", "g"),
        ("n", "h"), ("m", "j"), (",", "k"), (".", "l"), ("/", ";"),
    ]
    down_pairs = [(b, a) for a, b in up_pairs if a.isalpha() or b.isalpha()]

    def pairs_to_table(pairs: Sequence[Tuple[str, str]]) -> Dict[int, int]:
        src, dst = [], []
        for a, b in pairs:
            src.append(a)
            dst.append(b)
            if a.isalpha() and b.isalpha():
                src.append(a.upper())
                dst.append(b.upper())
        return str.maketrans("".join(src), "".join(dst))

    tables.append(("up", pairs_to_table(up_pairs)))
    tables.append(("down", pairs_to_table(down_pairs)))
    return tables


_QWERTY_TABLES = _build_qwerty_tables()


# ---------------------------------------------------------------------------
# Encodings / Representations
# ---------------------------------------------------------------------------

_B64_CHARS = set(string.ascii_letters + string.digits + "+/=")
_B64U_CHARS = set(string.ascii_letters + string.digits + "-_=")
_B32_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=")
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {c: i for i, c in enumerate(_B58_ALPHABET)}
_B62_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_B62_MAP = {c: i for i, c in enumerate(_B62_ALPHABET)}


def _valid_padding(s: str) -> bool:
    if "=" not in s:
        return True
    first_eq = s.index("=")
    return all(c == "=" for c in s[first_eq:])


@REGISTRY.register("base64", category="encoding", accepts_text=True)
def transform_base64(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    s = "".join(state.text.split())
    if len(s) < 4 or not set(s) <= _B64_CHARS or not _valid_padding(s):
        return
    if "=" not in s:
        rem = len(s) % 4
        if rem == 1:
            return
        if rem in (2, 3):
            s = s + ("=" * (4 - rem))
    elif len(s) % 4 != 0:
        return
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return
    if raw:
        yield CipherState.from_bytes(raw, state.steps + (TransformStep("base64"),), is_byte_output=True)


@REGISTRY.register("base64url", category="encoding", accepts_text=True)
def transform_base64url(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    s = "".join(state.text.split())
    # Only run if URL-safe chars '-' or '_' appear (otherwise identical to standard base64)
    if len(s) < 4 or ("-" not in s and "_" not in s):
        return
    if not set(s) <= _B64U_CHARS or not _valid_padding(s):
        return
    if "=" not in s:
        rem = len(s) % 4
        if rem == 1:
            return
        if rem in (2, 3):
            s = s + ("=" * (4 - rem))
    elif len(s) % 4 != 0:
        return
    try:
        raw = base64.urlsafe_b64decode(s)
    except (binascii.Error, ValueError):
        return
    if raw:
        yield CipherState.from_bytes(raw, state.steps + (TransformStep("base64url"),), is_byte_output=True)


@REGISTRY.register("base32", category="encoding", accepts_text=True)
def transform_base32(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    s = "".join(state.text.split())
    if len(s) < 2:
        return
    # Base32 is case-consistent (all upper or all lower, ignoring digits and '=')
    if not (s.isupper() or s.islower()):
        alpha_part = "".join(c for c in s if c.isalpha())
        if alpha_part and not (alpha_part.isupper() or alpha_part.islower()):
            return
    su = s.upper()
    if not set(su) <= _B32_CHARS or not _valid_padding(su):
        return
    if "=" not in su:
        rem = len(su) % 8
        if rem in (1, 3, 6):
            return
        if rem != 0:
            su = su + ("=" * (8 - rem))
    elif len(su) % 8 != 0:
        return
    try:
        raw = base64.b32decode(su, casefold=False)
    except (binascii.Error, ValueError):
        return
    if raw:
        yield CipherState.from_bytes(raw, state.steps + (TransformStep("base32"),), is_byte_output=True)


@REGISTRY.register("base58", category="encoding", accepts_text=True)
def transform_base58(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    s = "".join(state.text.split())
    if len(s) < 4 or not all(c in _B58_MAP for c in s):
        return
    n = 0
    for ch in s:
        n = n * 58 + _B58_MAP[ch]
    leading_zeros = len(s) - len(s.lstrip("1"))
    raw_body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    raw = (b"\x00" * leading_zeros) + raw_body
    if raw:
        yield CipherState.from_bytes(raw, state.steps + (TransformStep("base58"),), is_byte_output=True)


@REGISTRY.register("base62", category="encoding", accepts_text=True)
def transform_base62(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    s = "".join(state.text.split())
    if len(s) < 4 or not all(c in _B62_MAP for c in s):
        return
    n = 0
    for ch in s:
        n = n * 62 + _B62_MAP[ch]
    leading_zeros = len(s) - len(s.lstrip("0"))
    raw_body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    raw = (b"\x00" * leading_zeros) + raw_body
    if raw:
        yield CipherState.from_bytes(raw, state.steps + (TransformStep("base62"),), is_byte_output=True)


@REGISTRY.register("hex", category="encoding", accepts_text=True)
def transform_hex(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    cleaned = state.text.strip()
    for prefix in ("0x", "0X", "\\x"):
        cleaned = cleaned.replace(prefix, "")
    for sep in (" ", "\n", "\r", "\t", ":", "-", ","):
        cleaned = cleaned.replace(sep, "")
    if len(cleaned) < 4 or len(cleaned) % 2 != 0 or not all(c in string.hexdigits for c in cleaned):
        return
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError:
        return
    if raw:
        yield CipherState.from_bytes(raw, state.steps + (TransformStep("hex"),), is_byte_output=True)


@REGISTRY.register("binary", category="encoding", accepts_text=True)
def transform_binary(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    raw_str = state.text.strip()
    # Allow spaces, commas, or 0b prefixes
    tokens = [t[2:] if t.startswith(("0b", "0B")) else t for t in raw_str.replace(",", " ").split()]
    if not tokens:
        return
    if not all(t and set(t) <= {"0", "1"} for t in tokens):
        return

    if len(tokens) >= 2 and all(len(t) in (7, 8) for t in tokens):
        width = 8 if all(len(t) == 8 for t in tokens) else (7 if all(len(t) == 7 for t in tokens) else 0)
        if width:
            raw = bytes(int(t, 2) for t in tokens)
            yield CipherState.from_bytes(raw, state.steps + (TransformStep("binary", f"{width}-bit"),), is_byte_output=True)
            return

    bits = "".join(tokens)
    for width in (8, 7):
        if len(bits) >= width * 2 and len(bits) % width == 0:
            raw = bytes(int(bits[i : i + width], 2) for i in range(0, len(bits), width))
            yield CipherState.from_bytes(raw, state.steps + (TransformStep("binary", f"{width}-bit"),), is_byte_output=True)


@REGISTRY.register("decimal_ascii", category="encoding", accepts_text=True)
def transform_decimal_ascii(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    tokens = state.text.replace(",", " ").replace(";", " ").split()
    if len(tokens) < 3 or not all(t.isdigit() for t in tokens):
        return
    vals: List[int] = []
    for t in tokens:
        v = int(t, 10)
        if not (0 <= v <= 255):
            return
        vals.append(v)
    yield CipherState.from_bytes(bytes(vals), state.steps + (TransformStep("decimal_ascii"),), is_byte_output=True)


@REGISTRY.register("octal_ascii", category="encoding", accepts_text=True)
def transform_octal_ascii(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    tokens = state.text.replace(",", " ").replace(";", " ").replace("\\", " ").split()
    if len(tokens) < 3:
        return
    cleaned = [t[2:] if t.startswith(("0o", "0O")) else t for t in tokens]
    if not all(t and set(t) <= set("01234567") for t in cleaned):
        return
    vals: List[int] = []
    for t in cleaned:
        v = int(t, 8)
        if not (0 <= v <= 255):
            return
        vals.append(v)
    yield CipherState.from_bytes(bytes(vals), state.steps + (TransformStep("octal_ascii"),), is_byte_output=True)


@REGISTRY.register("url_decode", category="encoding", accepts_text=True)
def transform_url_decode(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    t = state.text
    if "%" not in t:
        return
    raw = urllib.parse.unquote_to_bytes(t)
    if raw != state.raw:
        yield CipherState.from_bytes(raw, state.steps + (TransformStep("url_decode"),), is_byte_output=True)


@REGISTRY.register("reverse", category="encoding", accepts_text=True, accepts_bytes=True)
def transform_reverse(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    if state.text is not None:
        if len(state.text) < 2:
            return
        rev = state.text[::-1]
        if rev != state.text:
            yield CipherState.from_text(rev, state.steps + (TransformStep("reverse"),), is_byte_output=state.is_byte_output)
    else:
        if len(state.raw) < 2:
            return
        rev_b = state.raw[::-1]
        if rev_b != state.raw:
            yield CipherState.from_bytes(rev_b, state.steps + (TransformStep("reverse_bytes"),), is_byte_output=True)


@REGISTRY.register("word_reverse", category="encoding", accepts_text=True)
def transform_word_reverse(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    words = state.text.split(" ")
    if len(words) < 2:
        return
    order_rev = " ".join(words[::-1])
    if order_rev != state.text:
        yield CipherState.from_text(order_rev, state.steps + (TransformStep("word_reverse", "order"),))
    each_rev = " ".join(w[::-1] for w in words)
    if each_rev != state.text and each_rev != order_rev:
        yield CipherState.from_text(each_rev, state.steps + (TransformStep("word_reverse", "each"),))


@REGISTRY.register("case_swap", category="encoding", accepts_text=True)
def transform_case_swap(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    swapped = state.text.swapcase()
    if swapped != state.text:
        yield CipherState.from_text(swapped, state.steps + (TransformStep("case_swap"),))


# ---------------------------------------------------------------------------
# Unkeyed / Sweepable Ciphers
# ---------------------------------------------------------------------------

def _has_alpha(text: str) -> bool:
    return any(("a" <= c <= "z") or ("A" <= c <= "Z") for c in text)


@REGISTRY.register("caesar", category="unkeyed", accepts_text=True)
def transform_caesar(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    t = state.text
    if not _has_alpha(t):
        return
    for shift, table in _CAESAR_TABLES:
        out = t.translate(table)
        yield CipherState.from_text(out, state.steps + (TransformStep("caesar", f"shift={shift}"),))


@REGISTRY.register("atbash", category="unkeyed", accepts_text=True)
def transform_atbash(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    t = state.text
    if not _has_alpha(t):
        return
    out = t.translate(_ATBASH_TABLE)
    if out != t:
        yield CipherState.from_text(out, state.steps + (TransformStep("atbash"),))


@REGISTRY.register("qwerty", category="unkeyed", accepts_text=True)
def transform_qwerty(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    t = state.text
    if not t:
        return
    for direction, table in _QWERTY_TABLES:
        out = t.translate(table)
        if out != t:
            yield CipherState.from_text(out, state.steps + (TransformStep("qwerty", direction),))


@REGISTRY.register("affine", category="unkeyed", accepts_text=True)
def transform_affine(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    t = state.text
    if not _has_alpha(t):
        return
    for a, b, table in _AFFINE_TABLES:
        out = t.translate(table)
        yield CipherState.from_text(out, state.steps + (TransformStep("affine", f"a={a},b={b}"),))


@REGISTRY.register("rail_fence", category="unkeyed", accepts_text=True)
def transform_rail_fence(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    t = state.text
    n = len(t)
    if n < 4:
        return
    for rails in range(2, min(11, n)):
        pattern: List[int] = []
        r, step = 0, 1
        for _ in range(n):
            pattern.append(r)
            if r == 0:
                step = 1
            elif r == rails - 1:
                step = -1
            r += step
        counts = [0] * rails
        for p in pattern:
            counts[p] += 1
        rail_slices: List[str] = []
        idx = 0
        for c in counts:
            rail_slices.append(t[idx : idx + c])
            idx += c
        pos = [0] * rails
        chars: List[str] = []
        for p in pattern:
            chars.append(rail_slices[p][pos[p]])
            pos[p] += 1
        out = "".join(chars)
        if out != t:
            yield CipherState.from_text(out, state.steps + (TransformStep("rail_fence", f"rails={rails}"),))


@REGISTRY.register("baconian", category="unkeyed", accepts_text=True)
def transform_baconian(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    # Extract A/B or 0/1 tokens ignoring spaces and common punctuation
    filtered = "".join(c for c in state.text if c.isalnum())
    if len(filtered) < 5 or len(filtered) % 5 != 0:
        return

    chars_upper = filtered.upper()
    if set(chars_upper) <= {"A", "B"}:
        zero_ch, one_ch, variant = "A", "B", "A/B"
    elif set(chars_upper) <= {"0", "1"}:
        zero_ch, one_ch, variant = "0", "1", "0/1"
    else:
        return

    bacon_24 = "ABCDEFGHIKLMNOPQRSTUWXYZ"  # I=J, U=V
    for invert in (False, True):
        z, o = (one_ch, zero_ch) if invert else (zero_ch, one_ch)
        vals: List[int] = []
        for i in range(0, len(chars_upper), 5):
            chunk = chars_upper[i : i + 5]
            bits = "".join("0" if c == z else "1" for c in chunk)
            vals.append(int(bits, 2))

        if all(v < 26 for v in vals):
            out26 = "".join(chr(65 + v) for v in vals)
            tag = f"{variant},26" + (",inv" if invert else "")
            yield CipherState.from_text(out26, state.steps + (TransformStep("baconian", tag),))

        if all(v < 24 for v in vals):
            out24 = "".join(bacon_24[v] for v in vals)
            tag = f"{variant},24" + (",inv" if invert else "")
            yield CipherState.from_text(out24, state.steps + (TransformStep("baconian", tag),))


@REGISTRY.register("single_byte_xor", category="unkeyed", accepts_text=True, accepts_bytes=True)
def transform_single_byte_xor(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    # Run on byte outputs or states with non-UTF-8 / non-printable bytes
    if not state.is_byte_output and state.text is not None:
        return
    raw = state.raw
    if not raw:
        return
    for key, table in _XOR_TABLES:
        out = raw.translate(table)
        if _is_printable_ascii_bytes(out, 0.85):
            yield CipherState.from_bytes(out, state.steps + (TransformStep("xor", f"0x{key:02x}"),), is_byte_output=True)


@REGISTRY.register("single_byte_add", category="unkeyed", accepts_text=True, accepts_bytes=True)
def transform_single_byte_add(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    # Run on byte outputs or states with non-UTF-8 / non-printable bytes
    if not state.is_byte_output and state.text is not None:
        return
    raw = state.raw
    if not raw:
        return
    for key, table in _MOD_SUB_TABLES:
        out = raw.translate(table)
        if _is_printable_ascii_bytes(out, 0.85):
            yield CipherState.from_bytes(out, state.steps + (TransformStep("mod_sub", f"k={key}"),), is_byte_output=True)


# ---------------------------------------------------------------------------
# Keyed Ciphers (Driven by Built-in + --wordlist Keys)
# ---------------------------------------------------------------------------

@REGISTRY.register("vigenere", category="keyed", accepts_text=True)
def transform_vigenere(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    t = state.text
    if not _has_alpha(t):
        return
    # Pre-extract alpha positions for fast key-stream application
    alpha_indices: List[Tuple[int, int, int]] = []
    chars = list(t)
    for i, ch in enumerate(chars):
        o = ord(ch)
        if 65 <= o <= 90:
            alpha_indices.append((i, o - 65, 65))
        elif 97 <= o <= 122:
            alpha_indices.append((i, o - 97, 97))

    for key in ctx.alpha_keys:
        shifts = [ord(k) - 97 for k in key]
        m = len(shifts)
        out_chars = chars[:]
        for li, (idx, val, base) in enumerate(alpha_indices):
            out_chars[idx] = chr(((val - shifts[li % m]) % 26) + base)
        yield CipherState.from_text("".join(out_chars), state.steps + (TransformStep("vigenere", f"key={key}"),))


@REGISTRY.register("beaufort", category="keyed", accepts_text=True)
def transform_beaufort(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    t = state.text
    if not _has_alpha(t):
        return
    alpha_indices: List[Tuple[int, int, int]] = []
    chars = list(t)
    for i, ch in enumerate(chars):
        o = ord(ch)
        if 65 <= o <= 90:
            alpha_indices.append((i, o - 65, 65))
        elif 97 <= o <= 122:
            alpha_indices.append((i, o - 97, 97))

    for key in ctx.alpha_keys:
        shifts = [ord(k) - 97 for k in key]
        m = len(shifts)
        out_chars = chars[:]
        for li, (idx, val, base) in enumerate(alpha_indices):
            out_chars[idx] = chr(((shifts[li % m] - val) % 26) + base)
        yield CipherState.from_text("".join(out_chars), state.steps + (TransformStep("beaufort", f"key={key}"),))


@REGISTRY.register("autokey", category="keyed", accepts_text=True)
def transform_autokey(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    t = state.text
    if not _has_alpha(t):
        return
    alpha_indices: List[Tuple[int, int, int]] = []
    chars = list(t)
    for i, ch in enumerate(chars):
        o = ord(ch)
        if 65 <= o <= 90:
            alpha_indices.append((i, o - 65, 65))
        elif 97 <= o <= 122:
            alpha_indices.append((i, o - 97, 97))

    for key in ctx.alpha_keys:
        kstream = [ord(k) - 97 for k in key]
        m = len(kstream)
        out_chars = chars[:]
        recovered: List[int] = []
        for li, (idx, val, base) in enumerate(alpha_indices):
            k = kstream[li] if li < m else recovered[li - m]
            p = (val - k) % 26
            recovered.append(p)
            out_chars[idx] = chr(p + base)
        yield CipherState.from_text("".join(out_chars), state.steps + (TransformStep("autokey", f"key={key}"),))


@REGISTRY.register("columnar", category="keyed", accepts_text=True)
def transform_columnar(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    t = state.text
    n = len(t)
    if n < 4:
        return
    for key, order in ctx.transposition_keys:
        k = len(order)
        if k >= n:
            continue
        full_rows = n // k
        rem = n % k
        cols: List[str] = [""] * k
        idx = 0
        for rank in range(k):
            col_idx = order.index(rank)
            col_len = full_rows + (1 if col_idx < rem else 0)
            cols[col_idx] = t[idx : idx + col_len]
            idx += col_len
        out_chars: List[str] = []
        total_rows = full_rows + (1 if rem else 0)
        for r in range(total_rows):
            for c_idx in range(k):
                if r < len(cols[c_idx]):
                    out_chars.append(cols[c_idx][r])
        out = "".join(out_chars)
        if out != t:
            yield CipherState.from_text(out, state.steps + (TransformStep("columnar", f"key={key}"),))


def _build_playfair_square(key: str) -> Tuple[str, Dict[str, Tuple[int, int]]]:
    seen: set[str] = set()
    square_chars: List[str] = []
    for ch in key.upper() + "ABCDEFGHIKLMNOPQRSTUVWXYZ":
        if ch == "J":
            ch = "I"
        if "A" <= ch <= "Z" and ch not in seen:
            seen.add(ch)
            square_chars.append(ch)
    grid = "".join(square_chars)
    pos = {ch: divmod(idx, 5) for idx, ch in enumerate(grid)}
    return grid, pos


@REGISTRY.register("playfair", category="keyed", accepts_text=True)
def transform_playfair(state: CipherState, ctx: SolverContext) -> Iterable[CipherState]:
    t = state.text
    # Playfair never outputs digits, and requires an even number of letters
    if any(ch.isdigit() for ch in t):
        return
    letters_only = [ch.upper() for ch in t if ("a" <= ch <= "z") or ("A" <= ch <= "Z")]
    if len(letters_only) < 4 or len(letters_only) % 2 != 0:
        return
    letters_norm = ["I" if ch == "J" else ch for ch in letters_only]

    for key in ctx.alpha_keys:
        grid, pos = _build_playfair_square(key)
        dec_letters: List[str] = []
        for i in range(0, len(letters_norm), 2):
            a, b = letters_norm[i], letters_norm[i + 1]
            ra, ca = pos[a]
            rb, cb = pos[b]
            if ra == rb:
                dec_letters.append(grid[ra * 5 + (ca - 1) % 5])
                dec_letters.append(grid[rb * 5 + (cb - 1) % 5])
            elif ca == cb:
                dec_letters.append(grid[((ra - 1) % 5) * 5 + ca])
                dec_letters.append(grid[((rb - 1) % 5) * 5 + cb])
            else:
                dec_letters.append(grid[ra * 5 + cb])
                dec_letters.append(grid[rb * 5 + ca])
        # Re-insert non-alpha characters (e.g. spaces) while matching original case pattern
        it = iter(dec_letters)
        out_chars: List[str] = []
        for ch in t:
            if ("a" <= ch <= "z") or ("A" <= ch <= "Z"):
                d = next(it)
                out_chars.append(d.lower() if ch.islower() else d)
            else:
                out_chars.append(ch)
        yield CipherState.from_text("".join(out_chars), state.steps + (TransformStep("playfair", f"key={key}"),))


# ---------------------------------------------------------------------------
# Beam Search Solver
# ---------------------------------------------------------------------------

def solve(
    text: str,
    lang: str = "en",
    depth: int = 3,
    beam_width: int = 25,
    wordlist_path: Optional[str] = None,
    top_n: int = 15,
) -> List[CipherState]:
    """Run multi-step beam search over all registered transforms."""
    if lang != "en":
        raise ValueError(f"Unsupported language '{lang}'. Currently only 'en' is supported.")
    if not (1 <= depth <= 4):
        raise ValueError("depth must be between 1 and 4.")
    if beam_width < 1:
        raise ValueError("beam_width must be at least 1.")

    ctx = SolverContext(lang=lang, wordlist_path=wordlist_path)
    transforms = REGISTRY.all_transforms()

    root = CipherState.from_text(text, steps=(), is_byte_output=False)
    root.score = ctx.scorer.score(root)

    beam: List[CipherState] = [root]
    # Track best states across all depths >= 1, keyed by raw bytes to stay unique
    best_pool: Dict[bytes, CipherState] = {}
    visited_raw: set[bytes] = {root.raw}

    for _d in range(1, depth + 1):
        next_candidates: Dict[bytes, CipherState] = {}

        for state in beam:
            for spec in transforms:
                if state.text is None:
                    if not spec.accepts_bytes:
                        continue
                else:
                    if not spec.accepts_text and not (spec.accepts_bytes and state.is_byte_output):
                        continue

                for child in spec.fn(state, ctx):
                    if child.raw in visited_raw or child.raw in next_candidates:
                        continue
                    next_candidates[child.raw] = child

        if not next_candidates:
            break

        scored_children: List[CipherState] = []
        for child in next_candidates.values():
            child.score = ctx.scorer.score(child)
            scored_children.append(child)
            visited_raw.add(child.raw)

            prev = best_pool.get(child.raw)
            if prev is None or child.score > prev.score:
                best_pool[child.raw] = child

        scored_children.sort(key=lambda s: s.score, reverse=True)
        beam = scored_children[:beam_width]

    results = sorted(best_pool.values(), key=lambda s: s.score, reverse=True)
    return results[:top_n]


# ---------------------------------------------------------------------------
# CLI & Demo Runner
# ---------------------------------------------------------------------------

DEMO_INPUTS: Tuple[str, ...] = (
    "Y tlqa xydvqwq suw efyl lqzwqe",
    "HW1uR2prTSMdYKRtygcrNSObgkPzlRBitmYbIRs1eFT3eDPuTWlivWYbIRs1eD",
)


def print_results(title: str, input_text: str, results: Sequence[CipherState]) -> None:
    print("=" * 78)
    print(title)
    print(f"Input : {input_text}")
    print("-" * 78)
    if not results:
        print("No decoded candidates found.")
        return
    for idx, state in enumerate(results, start=1):
        print(f"#{idx:02d} | Score: {state.score:6.2f} | Chain: {state.chain_str()}")
        print(f"     Output: {state.display_output()}")
    print("=" * 78)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Multi-step decoding and deciphering CLI tool using beam search.",
    )
    parser.add_argument("--text", type=str, help="Input ciphertext or encoded string to solve.")
    parser.add_argument("--lang", type=str, default="en", help="Target plaintext language (default: en).")
    parser.add_argument("--depth", type=int, default=3, help="Maximum transform chain depth, 1..4 (default: 3).")
    parser.add_argument("--beam-width", type=int, default=25, help="Top unique states kept per depth (default: 25).")
    parser.add_argument("--wordlist", type=str, default=None, help="Optional path to keyword/dictionary file.")
    parser.add_argument("--demo", action="store_true", help="Run built-in demo test cases.")
    parser.add_argument("-i", "--interactive", action="store_true", help="Prompt for ciphertexts interactively in the terminal.")
    return parser


def _run_demo(lang: str, depth: int, beam_width: int, wordlist_path: Optional[str]) -> None:
    for i, sample in enumerate(DEMO_INPUTS, start=1):
        results = solve(
            text=sample,
            lang=lang,
            depth=depth,
            beam_width=beam_width,
            wordlist_path=wordlist_path,
            top_n=15,
        )
        print_results(f"DEMO CASE {i} (depth={depth}, beam={beam_width})", sample, results)


def _run_interactive(lang: str, depth: int, beam_width: int, wordlist_path: Optional[str]) -> int:
    print("Interactive mode (press Enter or type 'demo' for built-in demo, 'quit' to exit).")
    while True:
        try:
            user_input = input("\nCiphertext > ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0

        if not user_input or user_input.lower() == "demo":
            _run_demo(lang, depth, beam_width, wordlist_path)
            continue
        if user_input.lower() in {"q", "quit", "exit"}:
            return 0

        results = solve(
            text=user_input,
            lang=lang,
            depth=depth,
            beam_width=beam_width,
            wordlist_path=wordlist_path,
            top_n=15,
        )
        print_results(f"SOLVER RESULTS (depth={depth}, beam={beam_width})", user_input, results)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    raw_argv = list(argv) if argv is not None else sys.argv[1:]

    if not raw_argv:
        if sys.stdin.isatty():
            raw_argv = ["--interactive"]
        else:
            print("No arguments supplied; running built-in --demo mode (use --help for CLI options).\n")
            raw_argv = ["--demo"]

    args = parser.parse_args(raw_argv)

    if not args.demo and not args.interactive and args.text is None:
        parser.print_usage(sys.stderr)
        print("cipher_solver.py: error: Provide --text <string>, --interactive, or --demo.", file=sys.stderr)
        return 2

    if not (1 <= args.depth <= 4):
        print("cipher_solver.py: error: --depth must be between 1 and 4.", file=sys.stderr)
        return 2
    if args.beam_width < 1:
        print("cipher_solver.py: error: --beam-width must be >= 1.", file=sys.stderr)
        return 2

    if args.interactive:
        return _run_interactive(args.lang, args.depth, args.beam_width, args.wordlist)

    if args.demo:
        _run_demo(args.lang, args.depth, args.beam_width, args.wordlist)
    else:
        results = solve(
            text=args.text,
            lang=args.lang,
            depth=args.depth,
            beam_width=args.beam_width,
            wordlist_path=args.wordlist,
            top_n=15,
        )
        print_results(f"SOLVER RESULTS (depth={args.depth}, beam={args.beam_width})", args.text, results)

    return 0


if __name__ == "__main__":
    sys.exit(main())
