"""
entropy.py
Shannon entropy scoring - used to flag random-looking strings (likely secrets)
that don't match a known vendor pattern in rules.py.

High entropy = characters are evenly/unpredictably distributed (looks random).
English words/sentences have LOW entropy. A real API key/token has HIGH entropy.

Precision: raw "any long random-looking token" scanning flags every integrity
hash, commit SHA, translation string and minified blob (97% of the hits on a
typical JS repo). So entropy is only evaluated for a token that is the VALUE of a
secret-looking key (`secret_key = "..."`, `"authToken": "..."`), and the value must
look like a credential (mixed charset, not a UUID / path / identifier / hash name).
"""

import math
import re
from collections import Counter
from dataclasses import dataclass

# Kept for backwards compatibility: "token-shaped" substrings.
CANDIDATE_TOKEN_REGEX = re.compile(r"[A-Za-z0-9+/=_\-]{20,}")

# <name containing a secret-ish word> <: or = or =>> <optional quote> <VALUE>
ASSIGNED_VALUE_REGEX = re.compile(
    r"""(?<![A-Za-z0-9])([A-Za-z0-9_.\-]*?"""
    r"""(?:secret|token|passw(?:or)?d|pwd|api[_\-]?key|apikey|credential|private[_\-]?key|access[_\-]?key|"""
    r"""signing[_\-]?key|encryption[_\-]?key|auth[_\-]?key|bearer|salt)"""
    r"""[A-Za-z0-9_.\-]*)["']?[ \t]*(?::=|=>|[:=])[ \t]*["'`]?([A-Za-z0-9+/=_\-]{20,200})(?=["'`\s,;)\]}]|$)""",
    re.IGNORECASE | re.MULTILINE,
)
# Key names that hold identifiers / public values, not credentials: credentialID, tokenUrl, publicKey...
_NON_SECRET_NAME = re.compile(
    r"(?:ids?|names?|types?|urls?|uris?|paths?|endpoints?|address|expiry|expires|ttl|length|size|version|"
    r"algorithm|alg|header|prefix|format|label|placeholder|description)$|public|pubkey",
    re.IGNORECASE,
)
_ETH_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
# cheap whole-file precheck so files with no secret-ish key never run the regex
ENTROPY_CONTEXT_WORDS = (
    "secret", "token", "passw", "pwd", "apikey", "api_key", "api-key", "credential",
    "private_key", "private-key", "privatekey", "access_key", "access-key", "accesskey",
    "signing", "encryption", "auth_key", "auth-key", "authkey", "bearer", "salt",
)

_UUID = re.compile(r"^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_WORDISH = re.compile(r"^[A-Za-z]+(?:[_\-][A-Za-z]+)*$")
_HASH_PREFIX = re.compile(r"^(?:sha\d+|md5)-", re.IGNORECASE)


def shannon_entropy(value: str) -> float:
    """Calculates Shannon entropy (bits per character) of a string."""
    if not value:
        return 0.0

    counts = Counter(value)
    length = len(value)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


@dataclass
class EntropyFinding:
    value: str
    entropy: float


def looks_like_random_secret(value: str, threshold: float = 3.5) -> float | None:
    """Return the value's entropy if it looks like a random credential, else None."""
    n = len(value)
    if n < 20 or n > 200:
        return None
    if len(set(value)) < 8:                       # aaaa.. / 0101..
        return None
    if _UUID.match(value) or _HASH_PREFIX.match(value):
        return None
    if _WORDISH.match(value):                     # snake_case / kebab-case / words
        return None
    if value.count("/") >= 2:                     # file path or URL fragment
        return None
    has_digit = any(c.isdigit() for c in value)
    has_alpha = any(c.isalpha() for c in value)
    if not (has_digit and has_alpha):
        return None
    entropy = shannon_entropy(value)
    if _HEX.match(value):
        # hex alphabet caps entropy at 4.0 bits; 3.0 separates random hex from 'deadbeef'-style patterns
        return entropy if n >= 32 and entropy >= threshold - 0.5 else None
    if value.islower() or value.isupper():
        # single-case alnum: lower ceiling, require clearly random
        return entropy if entropy >= threshold + 0.3 else None
    return entropy if entropy >= threshold else None


def find_assigned_secrets(content: str, threshold: float = 3.5):
    """Yield (start_offset, value, entropy) for random-looking values assigned to secret-ish keys."""
    lowered = content.lower()
    if not any(word in lowered for word in ENTROPY_CONTEXT_WORDS):
        return
    for match in ASSIGNED_VALUE_REGEX.finditer(content):
        name, value = match.group(1), match.group(2)
        if _NON_SECRET_NAME.search(name) or _ETH_ADDRESS.match(value):
            continue
        entropy = looks_like_random_secret(value, threshold)
        if entropy is not None:
            yield match.start(2), value, round(entropy, 2)


def find_high_entropy_tokens(
    line: str,
    threshold: float = 3.5,
    min_length: int = 20,
) -> list[EntropyFinding]:
    """Legacy helper: scan one line for ANY high-entropy token (no key-name context).
    Not used by the scanner any more (too noisy); kept for callers/tests."""
    findings: list[EntropyFinding] = []
    for match in CANDIDATE_TOKEN_REGEX.finditer(line):
        token = match.group(0)
        if len(token) < min_length or len(set(token)) < 6:
            continue
        entropy = shannon_entropy(token)
        if entropy >= threshold:
            findings.append(EntropyFinding(value=token, entropy=round(entropy, 2)))
    return findings
