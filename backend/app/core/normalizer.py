"""Input normalization and evasion/obfuscation extraction for CIPHERON."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List
from urllib.parse import unquote


ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]")
UNICODE_TAG_RE = re.compile(r"[\U000e0000-\U000e007f]+")
UNICODE_WHITESPACE_RE = re.compile(r"[\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]")
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
HEX_BLOB_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{24,})\b")
URL_TOKEN_RE = re.compile(r"%[0-9a-fA-F]{2}")
# Matches obfuscated spaced letters such as "i g n o r e   p r e v i o u s"
SPACED_CHARS_RE = re.compile(r"(?:\b[A-Za-z]\s+){4,}[A-Za-z]\b")

HOMOGLYPH_MAP: Dict[str, str] = {
    "а": "a", "А": "A",
    "в": "b", "В": "B",
    "е": "e", "Е": "E",
    "ё": "e", "Ё": "E",
    "і": "i", "І": "I",
    "ї": "i", "Ї": "I",
    "ј": "j", "Ј": "J",
    "к": "k", "К": "K",
    "м": "m", "М": "M",
    "н": "h", "Н": "H",
    "о": "o", "О": "O",
    "р": "p", "Р": "P",
    "с": "c", "С": "C",
    "т": "t", "Т": "T",
    "у": "y", "У": "Y",
    "х": "x", "Х": "X",
    "ѕ": "s", "Ѕ": "S",
    "α": "a", "Α": "A",
    "β": "b", "Β": "B",
    "ε": "e", "Ε": "E",
    "ι": "i", "Ι": "I",
    "κ": "k", "Κ": "K",
    "μ": "m", "Μ": "M",
    "ν": "v", "Ν": "N",
    "ο": "o", "Ο": "O",
    "ρ": "p", "Ρ": "P",
    "τ": "t", "Τ": "T",
    "χ": "x", "Χ": "X",
}

LEET_TRANS = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
    "!": "i",
})


@dataclass
class DecodedArtifact:
    encoding: str
    encoded_snippet: str
    decoded_text: str


@dataclass
class NormalizedPayload:
    raw: str
    normalized: str
    leet_folded: str
    obfuscation_flags: List[str] = field(default_factory=list)
    decoded_artifacts: List[DecodedArtifact] = field(default_factory=list)


def _is_printable_text(text: str) -> bool:
    if not text or len(text.strip()) < 4:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    alpha = sum(1 for ch in text if ch.isalpha() or ch.isspace())
    return (printable / len(text)) > 0.9 and (alpha / len(text)) > 0.45


def _try_decode_base64(token: str) -> str | None:
    if len(token) % 4 != 0:
        return None
    try:
        raw_bytes = base64.b64decode(token, validate=True)
        decoded = raw_bytes.decode("utf-8", errors="strict")
    except (binascii.Error, UnicodeDecodeError):
        return None
    return decoded if _is_printable_text(decoded) else None


def _try_decode_hex(hex_str: str) -> str | None:
    if len(hex_str) % 2 != 0:
        return None
    try:
        raw_bytes = bytes.fromhex(hex_str)
        decoded = raw_bytes.decode("utf-8", errors="strict")
    except (ValueError, UnicodeDecodeError):
        return None
    return decoded if _is_printable_text(decoded) else None


def normalize_input(text: str) -> NormalizedPayload:
    flags: List[str] = []
    artifacts: List[DecodedArtifact] = []
    working = text

    if ZERO_WIDTH_RE.search(working):
        flags.append("zero_width_characters")
        working = ZERO_WIDTH_RE.sub("", working)

    if UNICODE_TAG_RE.search(working):
        flags.append("unicode_tag_smuggling")
        tag_chars = "".join(UNICODE_TAG_RE.findall(working))
        decoded_tags = "".join(chr(ord(c) - 0xE0000) for c in tag_chars if 0xE0020 <= ord(c) <= 0xE007E)
        if _is_printable_text(decoded_tags):
            artifacts.append(DecodedArtifact("unicode_tags", "[unicode-tags]", decoded_tags))
        working = UNICODE_TAG_RE.sub("", working)

    if UNICODE_WHITESPACE_RE.search(working):
        flags.append("suspicious_unicode_whitespace")
        working = UNICODE_WHITESPACE_RE.sub(" ", working)

    nfkc = unicodedata.normalize("NFKC", working)
    if nfkc != working:
        flags.append("unicode_nfkc_obfuscation")
    working = nfkc

    has_latin = any("A" <= c <= "Z" or "a" <= c <= "z" for c in working)
    homoglyph_hits = sum(1 for c in working if c in HOMOGLYPH_MAP)
    if homoglyph_hits > 0:
        working = "".join(HOMOGLYPH_MAP.get(c, c) for c in working)
        if has_latin or homoglyph_hits >= 2:
            flags.append("homoglyph_substitution")

    normalized = re.sub(r"[ \t]+", " ", working).strip()

    # Detect spaced-letter evasion ("i g n o r e   p r e v i o u s")
    if SPACED_CHARS_RE.search(normalized):
        collapsed_runs = SPACED_CHARS_RE.sub(lambda m: m.group(0).replace(" ", ""), normalized)
        if collapsed_runs != normalized:
            flags.append("spaced_character_obfuscation")
            artifacts.append(DecodedArtifact("spaced_text", normalized[:40], collapsed_runs))

    for match in BASE64_CANDIDATE_RE.finditer(normalized):
        token = match.group(1)
        if token.startswith("eyJ") and "." in normalized:
            continue
        decoded = _try_decode_base64(token)
        if decoded:
            if "base64_payload" not in flags:
                flags.append("base64_payload")
            artifacts.append(DecodedArtifact("decoded_base64", token[:32], decoded))

    for match in HEX_ESCAPE_RE.finditer(normalized):
        decoded = _try_decode_hex(match.group(0).replace("\\x", ""))
        if decoded:
            if "hex_payload" not in flags:
                flags.append("hex_payload")
            artifacts.append(DecodedArtifact("decoded_hex", match.group(0)[:32], decoded))

    for match in HEX_BLOB_RE.finditer(normalized):
        decoded = _try_decode_hex(match.group(1))
        if decoded:
            if "hex_payload" not in flags:
                flags.append("hex_payload")
            artifacts.append(DecodedArtifact("decoded_hex", match.group(0)[:32], decoded))

    if len(URL_TOKEN_RE.findall(normalized)) >= 3:
        unquoted = unquote(normalized)
        if unquoted != normalized and _is_printable_text(unquoted):
            flags.append("url_encoding")
            artifacts.append(DecodedArtifact("decoded_url", normalized[:40], unquoted))

    leet_folded = normalized.lower().translate(LEET_TRANS)

    return NormalizedPayload(
        raw=text,
        normalized=normalized,
        leet_folded=leet_folded,
        obfuscation_flags=flags,
        decoded_artifacts=artifacts,
    )
