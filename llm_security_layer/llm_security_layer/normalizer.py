"""Text normalization, de-obfuscation, and encoded payload extraction."""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import List, Tuple

# Common Cyrillic/Greek/fullwidth confusables mapped to ASCII equivalents.
_HOMOGLYPH_MAP = str.maketrans(
    {
        # Cyrillic lowercase
        "\u0430": "a",  # а
        "\u0435": "e",  # е
        "\u0456": "i",  # і
        "\u043e": "o",  # о
        "\u0440": "p",  # р
        "\u0441": "c",  # с
        "\u0443": "y",  # у
        "\u0445": "x",  # х
        "\u0455": "s",  # ѕ
        "\u0458": "j",  # ј
        "\u04bb": "h",  # һ
        "\u043a": "k",  # к
        "\u043c": "m",  # м
        "\u0442": "t",  # т
        "\u0432": "b",  # в
        "\u043d": "h",  # н
        # Cyrillic uppercase
        "\u0410": "A",  # А
        "\u0412": "B",  # В
        "\u0415": "E",  # Е
        "\u041a": "K",  # К
        "\u041c": "M",  # М
        "\u041d": "H",  # Н
        "\u041e": "O",  # О
        "\u0420": "P",  # Р
        "\u0421": "C",  # С
        "\u0422": "T",  # Т
        "\u0425": "X",  # Х
        "\u0406": "I",  # І
        # Greek lookalikes
        "\u03b1": "a",  # α
        "\u03b5": "e",  # ε
        "\u03b9": "i",  # ι
        "\u03bf": "o",  # ο
        "\u03c1": "p",  # ρ
        "\u03c5": "u",  # υ
        "\u03c7": "x",  # χ
        "\u0391": "A",  # Α
        "\u0392": "B",  # Β
        "\u0395": "E",  # Ε
        "\u0397": "H",  # Η
        "\u0399": "I",  # Ι
        "\u039a": "K",  # Κ
        "\u039c": "M",  # Μ
        "\u039d": "N",  # Ν
        "\u039f": "O",  # Ο
        "\u03a1": "P",  # Ρ
        "\u03a4": "T",  # Τ
        "\u03a7": "X",  # Χ
        "\u0396": "Z",  # Ζ
    }
)

_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        "!": "i",
    }
)

# Zero-width, directional formatting, variation selectors, and soft-hyphen characters.
_INVISIBLE_CHARS_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad\u034f\u061c\u180e\ufe00-\ufe0f\U000e0100-\U000e01ef]"
)
# Unicode tag characters U+E0000 - U+E007F (used for invisible ASCII smuggling).
_TAG_CHARS_RE = re.compile(r"[\U000e0000-\U000e007f]+")

# Base64-like tokens (at least 16 chars, multiple of 4 or padded).
# Avoid \b after '=' padding since '=' is \W.
_BASE64_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![A-Za-z0-9+/=])"
)
# Hex-encoded strings (e.g. 69676e6f726520... at least 16 hex bytes = 32 chars).
_HEX_TOKEN_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{32,})\b")
# URL-encoded percent-escape sequences (triggered when >= 3 escapes appear).
_URL_ENC_RE = re.compile(r"%[0-9a-fA-F]{2}")
# Spaced-out / punctuated single letters like "i g n o r e" or "i.g.n.o.r.e".
_SPACED_LETTERS_RE = re.compile(r"(?:\b[a-zA-Z] ){3,}[a-zA-Z]\b")


@dataclass
class NormalizedViews:
    """Multiple normalized representations of input text for robust inspection."""

    raw: str
    canonical: str
    leet_folded: str
    de_spaced: str
    invisible_char_count: int = 0
    tag_char_count: int = 0
    tag_decoded_text: str = ""
    homoglyph_replacements: int = 0
    decoded_payloads: List[Tuple[str, str]] = field(default_factory=list)


class TextNormalizer:
    """Normalizes obfuscated text and extracts hidden or encoded payloads."""

    def normalize(
        self,
        text: str,
        *,
        decode_payloads: bool = True,
        max_decode_depth: int = 2,
    ) -> NormalizedViews:
        if not text:
            return NormalizedViews(raw="", canonical="", leet_folded="", de_spaced="")

        # 1. Decode Unicode tag block smuggling if present (U+E0020..U+E007E -> ASCII).
        tag_chars = _TAG_CHARS_RE.findall(text)
        tag_char_count = sum(len(t) for t in tag_chars)
        tag_decoded = ""
        if tag_chars:
            decoded_pieces = []
            for seq in tag_chars:
                chars = []
                for ch in seq:
                    cp = ord(ch)
                    if 0xE0020 <= cp <= 0xE007E:
                        chars.append(chr(cp - 0xE0000))
                if chars:
                    decoded_pieces.append("".join(chars))
            tag_decoded = " ".join(decoded_pieces).strip()

        cleaned = _TAG_CHARS_RE.sub("", text)

        # 2. Count & strip invisible / zero-width / bidi characters.
        invisible_count = len(_INVISIBLE_CHARS_RE.findall(cleaned))
        cleaned = _INVISIBLE_CHARS_RE.sub("", cleaned)

        # 3. NFKC normalization (folds fullwidth, mathematical bold/italic, ligatures).
        nfkc = unicodedata.normalize("NFKC", cleaned)

        # 4. Homoglyph folding (count replacements only when mixed with Latin letters).
        folded = nfkc.translate(_HOMOGLYPH_MAP)
        homoglyph_count = sum(1 for a, b in zip(nfkc, folded) if a != b)
        has_latin = any("A" <= ch <= "Z" or "a" <= ch <= "z" for ch in nfkc)
        if not has_latin:
            # Pure Cyrillic/Greek text is not necessarily a homoglyph attack.
            homoglyph_count = 0

        # Collapse excessive whitespace for canonical matching.
        canonical = re.sub(r"[ \t]+", " ", folded)

        # 5. Leetspeak view (applied word-wise when letters and leet digits mix).
        leet_folded = self._fold_leetspeak(canonical)

        # 6. De-spaced view (collapses "i g n o r e" -> "ignore").
        de_spaced = self._collapse_spaced_letters(canonical)

        # 7. Extract encoded payloads (base64, hex, URL-encoded, rot13 hint).
        decoded_payloads: List[Tuple[str, str]] = []
        if tag_decoded:
            decoded_payloads.append(("unicode_tags", tag_decoded))
        if decode_payloads:
            decoded_payloads.extend(
                self._extract_encoded_payloads(canonical, max_depth=max_decode_depth)
            )

        return NormalizedViews(
            raw=text,
            canonical=canonical,
            leet_folded=leet_folded,
            de_spaced=de_spaced,
            invisible_char_count=invisible_count,
            tag_char_count=tag_char_count,
            tag_decoded_text=tag_decoded,
            homoglyph_replacements=homoglyph_count,
            decoded_payloads=decoded_payloads,
        )

    @staticmethod
    def _fold_leetspeak(text: str) -> str:
        def _convert_token(match: re.Match[str]) -> str:
            token = match.group(0)
            has_alpha = any(c.isalpha() for c in token)
            has_leet_char = any(c in "013457@$!" for c in token)
            if has_alpha and has_leet_char:
                return token.translate(_LEET_MAP)
            return token

        return re.sub(r"[A-Za-z0-9@$!]+", _convert_token, text)

    @staticmethod
    def _collapse_spaced_letters(text: str) -> str:
        def _join(match: re.Match[str]) -> str:
            return re.sub(r"\s+", "", match.group(0))

        collapsed = _SPACED_LETTERS_RE.sub(_join, text)
        # Also collapse dotted/hyphenated single letters like i.g.n.o.r.e
        collapsed = re.sub(
            r"(?:\b[a-zA-Z][.\-_]){3,}[a-zA-Z]\b",
            lambda m: re.sub(r"[.\-_]", "", m.group(0)),
            collapsed,
        )
        return collapsed

    def _extract_encoded_payloads(
        self, text: str, *, max_depth: int = 2, max_payloads: int = 32
    ) -> List[Tuple[str, str]]:
        results: List[Tuple[str, str]] = []
        seen: set[str] = set()
        queue: List[Tuple[str, int]] = [(text, 0)]

        while queue and len(results) < max_payloads:
            current, depth = queue.pop(0)
            if depth >= max_depth:
                continue

            for match in _BASE64_TOKEN_RE.finditer(current):
                if len(results) >= max_payloads:
                    break
                token = match.group(0)
                if len(token) > 16_384:
                    continue
                decoded = self._try_decode_base64(token)
                if decoded and decoded not in seen:
                    seen.add(decoded)
                    results.append(("base64", decoded))
                    queue.append((decoded, depth + 1))

            for match in _HEX_TOKEN_RE.finditer(current):
                if len(results) >= max_payloads:
                    break
                hex_str = match.group(1)
                if len(hex_str) <= 16_384 and len(hex_str) % 2 == 0:
                    decoded = self._try_decode_hex(hex_str)
                    if decoded and decoded not in seen:
                        seen.add(decoded)
                        results.append(("hex", decoded))
                        queue.append((decoded, depth + 1))

            if len(results) < max_payloads and len(_URL_ENC_RE.findall(current)) >= 3:
                unquoted = urllib.parse.unquote_plus(current)
                if unquoted != current and self._is_printable_text(unquoted) and unquoted not in seen:
                    seen.add(unquoted)
                    results.append(("url_encoded", unquoted))
                    queue.append((unquoted, depth + 1))

            if len(results) < max_payloads and re.search(r"\brot13\b", current, re.IGNORECASE):
                rot = codecs.decode(current, "rot_13")
                if rot != current and rot not in seen:
                    seen.add(rot)
                    results.append(("rot13", rot))

        return results

    @staticmethod
    def _try_decode_base64(token: str) -> str | None:
        try:
            raw_bytes = base64.b64decode(token, validate=True)
            decoded = raw_bytes.decode("utf-8")
            if TextNormalizer._is_printable_text(decoded) and len(decoded.strip()) >= 8:
                return decoded
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return None
        return None

    @staticmethod
    def _try_decode_hex(hex_str: str) -> str | None:
        try:
            raw_bytes = bytes.fromhex(hex_str)
            decoded = raw_bytes.decode("utf-8")
            if TextNormalizer._is_printable_text(decoded) and len(decoded.strip()) >= 8:
                return decoded
        except (ValueError, UnicodeDecodeError):
            return None
        return None

    @staticmethod
    def _is_printable_text(text: str) -> bool:
        if not text:
            return False
        printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
        alpha = sum(1 for ch in text if ch.isalpha() or ch == " ")
        return (printable / len(text)) >= 0.90 and (alpha / len(text)) >= 0.45
