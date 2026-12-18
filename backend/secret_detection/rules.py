"""
rules.py
Regex-based secret detection rules, inspired by gitleaks' default ruleset.
Each rule matches a known secret "shape" (vendor key formats, tokens, etc.)

Accuracy/speed design (gitleaks/trufflehog style):
  * `keywords`  - cheap lowercase substrings. A rule's regex only runs on a file
                  that contains at least one of them (most files skip most rules).
  * `precision` - "high": vendor-specific formats, run on every file.
                  "low" : context-dependent rules (generic key=value, JWT); skipped
                          in tests/fixtures/docs/locale files and minified bundles,
                          where they produce almost only noise.
  * `secret_group` / `min_entropy` / `validator` - the secret VALUE is extracted and
                  must look random (not a word, placeholder, hash-in-a-comment...).

NOTE: Pattern-based, deterministic checks only - no external API calls.
"""

import base64
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from re import Pattern


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class SecretRule:
    id: str
    description: str
    regex: Pattern
    severity: Severity
    keywords: tuple[str, ...] = ()            # lowercase; () = always run
    precision: str = "high"                    # "high" | "low"
    secret_group: int = 0                      # regex group holding the secret value
    min_entropy: float = 0.0                   # Shannon bits/char required of the secret
    validator: Callable[[str], bool] | None = None


# --------------------------------------------------------------------------
# validators
# --------------------------------------------------------------------------
_IDENTIFIER = re.compile(r"^[A-Za-z]+(?:[A-Z][a-z0-9]*)*$|^[a-z]+(?:[_\-][a-z0-9]+)*$|^[A-Z]+(?:_[A-Z0-9]+)*$")
_NON_SECRET_WORDS = {
    "true", "false", "null", "none", "undefined", "string", "password", "passwd", "secret",
    "token", "apikey", "api_key", "admin", "root", "user", "username", "changeit", "changeme",
    "required", "optional", "default", "example", "required", "hidden", "input", "bearer",
}


def _plausible_secret_value(value: str) -> bool:
    """Reject values that are obviously identifiers/words rather than credentials."""
    if len(value) < 10 or value.lower() in _NON_SECRET_WORDS:
        return False
    if len(set(value)) < 5:                     # aaaaaaaaaa / 0000000000
        return False
    has_digit = any(c.isdigit() for c in value)
    has_alpha = any(c.isalpha() for c in value)
    has_symbol = any(not c.isalnum() for c in value)
    if not has_digit and not has_symbol:
        # pure letters: a camelCase / snake_case / lowercase word is code, not a key
        if _IDENTIFIER.match(value):
            return False
        if has_alpha and value.isalpha() and value.islower():
            return False
    return True


def _valid_jwt(value: str) -> bool:
    try:
        header = value.split(".", 1)[0]
        header += "=" * (-len(header) % 4)
        parsed = json.loads(base64.urlsafe_b64decode(header))
        return isinstance(parsed, dict) and "alg" in parsed
    except Exception:  # noqa: BLE001
        return False


_DB_PASSWORD_PLACEHOLDERS = {
    "password", "pass", "passwd", "pwd", "secret", "changeme", "changeit", "postgres", "root",
    "admin", "user", "example", "test", "mysql", "redis", "guest", "db_password",
}


def _real_db_password(value: str) -> bool:
    v = value.strip().strip("'\"")
    if v.lower() in _DB_PASSWORD_PLACEHOLDERS or len(v) < 4:
        return False
    if v.startswith(("$", "{", "<", "%", "@")) or "*" * 3 in v:
        return False
    return True


# --------------------------------------------------------------------------
# rules
# --------------------------------------------------------------------------
SECRET_RULES: list[SecretRule] = [
    SecretRule(
        id="aws-access-key",
        description="AWS Access Key ID",
        regex=re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b"),
        severity=Severity.CRITICAL,
        keywords=("akia", "asia", "a3t", "agpa", "aida", "aroa", "aipa", "anpa", "anva"),
    ),
    SecretRule(
        # Anchored on the variable name. The old "any 40-char token" rule flagged every
        # git SHA, integrity hash and long identifier in a repository.
        id="aws-secret-key",
        description="AWS Secret Access Key",
        regex=re.compile(
            r"""(?i)(?<![A-Za-z0-9])(?:aws[_\-]?secret[_\-]?(?:access[_\-]?)?key|secret[_\-]?access[_\-]?key|aws[_\-]?secret)"""
            r"""["']?[ \t]*(?:=>|:=|[:=])[ \t]*["'`]?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"""
        ),
        severity=Severity.CRITICAL,
        keywords=("secret",),
        secret_group=1,
        min_entropy=3.5,
    ),
    SecretRule(
        id="github-token",
        description="GitHub Personal Access / App Token",
        regex=re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
        severity=Severity.CRITICAL,
        keywords=("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    ),
    SecretRule(
        id="github-fine-grained-token",
        description="GitHub Fine-Grained Personal Access Token",
        regex=re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b"),
        severity=Severity.CRITICAL,
        keywords=("github_pat_",),
    ),
    SecretRule(
        id="gitlab-token",
        description="GitLab Personal Access Token",
        regex=re.compile(r"\bglpat-[A-Za-z0-9\-_]{20}\b"),
        severity=Severity.CRITICAL,
        keywords=("glpat-",),
    ),
    SecretRule(
        id="slack-token",
        description="Slack Token",
        regex=re.compile(r"\bxox[baprs]-[0-9a-zA-Z]{10,48}\b"),
        severity=Severity.HIGH,
        keywords=("xox",),
    ),
    SecretRule(
        id="slack-webhook",
        description="Slack Webhook URL",
        regex=re.compile(
            r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]{8,12}/B[A-Za-z0-9_]{8,12}/[A-Za-z0-9_]{24}"
        ),
        severity=Severity.HIGH,
        keywords=("hooks.slack.com",),
    ),
    SecretRule(
        id="google-api-key",
        description="Google API Key",
        regex=re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        severity=Severity.HIGH,
        keywords=("aiza",),
    ),
    SecretRule(
        # pk_* keys are publishable (public by design) - only secret/restricted keys are credentials.
        id="stripe-key",
        description="Stripe API Key",
        regex=re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,99}\b"),
        severity=Severity.CRITICAL,
        keywords=("_live_", "_test_"),
    ),
    SecretRule(
        id="openai-key",
        description="OpenAI API Key",
        regex=re.compile(
            r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}\b|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b|\bsk-[A-Za-z0-9]{48}\b"
        ),
        severity=Severity.HIGH,
        keywords=("sk-",),
        min_entropy=3.5,
    ),
    SecretRule(
        id="sendgrid-key",
        description="SendGrid API Key",
        regex=re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
        severity=Severity.HIGH,
        keywords=("sg.",),
    ),
    SecretRule(
        id="pypi-token",
        description="PyPI Upload Token",
        regex=re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}\b"),
        severity=Severity.HIGH,
        keywords=("pypi-",),
    ),
    SecretRule(
        id="azure-storage-key",
        description="Azure Storage Account Key",
        regex=re.compile(r"AccountKey=([A-Za-z0-9+/=]{60,})"),
        severity=Severity.CRITICAL,
        keywords=("accountkey",),
        secret_group=1,
    ),
    SecretRule(
        id="private-key-block",
        description="PEM-format Private Key",
        regex=re.compile(r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED) )?PRIVATE KEY(?: BLOCK)?-----"),
        severity=Severity.CRITICAL,
        keywords=("private key",),
    ),
    SecretRule(
        id="npm-token",
        description="npm Access Token",
        regex=re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
        severity=Severity.HIGH,
        keywords=("npm_",),
    ),
    SecretRule(
        id="db-connection-string",
        description="Database connection string with embedded credentials",
        regex=re.compile(
            r"""\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^:\s/@'"]+:([^@\s'"]+)@[^\s'"]+""",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        keywords=("://",),
        secret_group=1,
        validator=_real_db_password,
    ),
    SecretRule(
        id="jwt",
        description="JSON Web Token",
        regex=re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\b"),
        severity=Severity.MEDIUM,
        keywords=("eyj",),
        precision="low",
        validator=_valid_jwt,
    ),
    SecretRule(
        id="generic-api-key-assignment",
        description="Generic API key / secret / token assigned in code or config",
        regex=re.compile(
            r"""(?<![A-Za-z0-9])(?:api[_\-]?key|apikey|secret[_\-]?key|access[_\-]?token|auth[_\-]?token|client[_\-]?secret|password|passwd)"""
            r"""["']?[ \t]*(?::=|=>|[:=])[ \t]*["'`]?([A-Za-z0-9_\-/+=]{10,})["'`]?""",
            re.IGNORECASE,
        ),
        severity=Severity.MEDIUM,
        keywords=("api_key", "api-key", "apikey", "secret_key", "secret-key", "secretkey", "access_token",
                  "access-token", "auth_token", "auth-token", "client_secret", "client-secret", "password", "passwd"),
        precision="low",
        secret_group=1,
        min_entropy=3.0,
        validator=_plausible_secret_value,
    ),
    SecretRule(
        # Hard-coded key passed straight to a crypto/JWT call, e.g. createHmac('sha256', 'pa4qacea4VK9...').
        id="hardcoded-crypto-secret",
        description="Hard-coded secret passed to a cryptographic / JWT signing call",
        regex=re.compile(
            r"""(?:createHmac|createCipheriv|createCipher|createDecipheriv|pbkdf2(?:Sync)?|jwt\.(?:sign|verify)|hmac\.new|HMAC\.new)"""
            r"""[ \t]*\([ \t]*[^,()\n]*,[ \t]*['"]([^'"\n]{12,})['"]""",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        keywords=("createhmac", "createcipher", "createdecipher", "pbkdf2", "jwt.sign", "jwt.verify", "hmac.new"),
        precision="low",
        secret_group=1,
        min_entropy=3.0,
        validator=_plausible_secret_value,
    ),

    # ---- additional vendor formats (high precision, keyword-gated) -----------
    SecretRule(
        id="anthropic-key",
        description="Anthropic API Key",
        regex=re.compile(r"\bsk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_\-]{60,}\b"),
        severity=Severity.HIGH,
        keywords=("sk-ant-",),
        min_entropy=3.5,
    ),
    SecretRule(
        id="huggingface-token",
        description="Hugging Face Access Token",
        regex=re.compile(r"\bhf_[A-Za-z0-9]{34,}\b"),
        severity=Severity.HIGH,
        keywords=("hf_",),
        min_entropy=3.5,
    ),
    SecretRule(
        id="twilio-api-key",
        description="Twilio API Key SID",
        regex=re.compile(r"\bSK[0-9a-fA-F]{32}\b"),
        severity=Severity.HIGH,
        keywords=("twilio",),
        min_entropy=3.0,
    ),
    SecretRule(
        id="mailgun-key",
        description="Mailgun API Key",
        regex=re.compile(r"\bkey-[0-9a-f]{32}\b"),
        severity=Severity.HIGH,
        keywords=("mailgun",),
        min_entropy=3.0,
    ),
    SecretRule(
        id="discord-webhook",
        description="Discord Webhook URL",
        regex=re.compile(
            r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_\-]{60,}"
        ),
        severity=Severity.HIGH,
        keywords=("discord",),
    ),
    SecretRule(
        id="telegram-bot-token",
        description="Telegram Bot Token",
        regex=re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b"),
        severity=Severity.HIGH,
        keywords=(":aa",),
    ),
    SecretRule(
        id="shopify-token",
        description="Shopify Access Token",
        regex=re.compile(r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b"),
        severity=Severity.HIGH,
        keywords=("shpat_", "shpca_", "shppa_", "shpss_"),
    ),
    SecretRule(
        id="digitalocean-token",
        description="DigitalOcean Personal Access Token",
        regex=re.compile(r"\bdop_v1_[a-f0-9]{64}\b"),
        severity=Severity.HIGH,
        keywords=("dop_v1_",),
    ),
    SecretRule(
        id="stripe-webhook-secret",
        description="Stripe Webhook Signing Secret",
        regex=re.compile(r"\bwhsec_[A-Za-z0-9]{32,}\b"),
        severity=Severity.HIGH,
        keywords=("whsec_",),
        min_entropy=3.0,
    ),
    SecretRule(
        id="square-token",
        description="Square Access Token",
        regex=re.compile(r"\bsq0(?:atp|csp)-[0-9A-Za-z_\-]{22,43}\b"),
        severity=Severity.HIGH,
        keywords=("sq0",),
    ),
    SecretRule(
        id="docker-hub-token",
        description="Docker Hub Personal Access Token",
        regex=re.compile(r"\bdckr_pat_[A-Za-z0-9_\-]{27,}\b"),
        severity=Severity.HIGH,
        keywords=("dckr_pat_",),
    ),
    SecretRule(
        # .npmrc: //registry.npmjs.org/:_authToken=<token>  (${NPM_TOKEN} references are not matched)
        id="npmrc-auth-token",
        description="npm registry auth token in .npmrc",
        regex=re.compile(r"""_authToken[ \t]*=[ \t]*["']?([A-Za-z0-9\-_.]{20,})["']?"""),
        severity=Severity.HIGH,
        keywords=("_authtoken",),
        secret_group=1,
        min_entropy=3.5,
    ),
    SecretRule(
        id="url-basic-auth",
        description="Credentials embedded in a URL (user:password@host)",
        regex=re.compile(r"""\bhttps?://[^\s:/@'"<>]{1,64}:([^\s@/'"<>]{6,})@[A-Za-z0-9.\-]+"""),
        severity=Severity.HIGH,
        keywords=("://",),
        precision="low",
        secret_group=1,
        min_entropy=2.5,
        validator=_real_db_password,
    ),
    SecretRule(
        # JWT_SECRET=..., SESSION_SECRET: '...', GITHUB_TOKEN = "...", private_key: "..."
        id="generic-secret-assignment",
        description="Hard-coded secret / token / private key assigned to a *_SECRET, *_TOKEN or *_PRIVATE_KEY variable",
        regex=re.compile(
            r"""(?<![A-Za-z0-9])[A-Za-z0-9_\-]{0,40}(?:secret|token|private[_\-]?key|passphrase)s?[\"']?[ \t]*(?::=|=>|[:=])[ \t]*[\"'`]([A-Za-z0-9_\-/+=.]{16,})[\"'`]""",
            re.IGNORECASE,
        ),
        severity=Severity.MEDIUM,
        keywords=("secret", "token", "private_key", "private-key", "privatekey", "passphrase"),
        precision="low",
        secret_group=1,
        min_entropy=3.6,
        validator=_plausible_secret_value,
    ),
]

# Lines containing this marker are skipped - equivalent to gitleaks:allow.
# e.g.  demo_key = "AKIAFAKEFAKEFAKEFAKE"  # secureflow:allow
ALLOWLIST_MARKER = "secureflow:allow"

# Paths/extensions we never want to scan (matched with `.search` on the repo-relative path).
DEFAULT_IGNORE_PATTERNS: list[Pattern] = [
    re.compile(
        r"(?:^|/)(?:node_modules|\.git|\.next|\.nuxt|__pycache__|\.venv|venv|dist|build|bower_components|"
        r"\.terraform|\.gradle|\.idea|\.vscode|coverage|\.cache|\.mypy_cache|\.pytest_cache|\.tox|"
        r"site-packages|\.yarn)/"
    ),
    # lockfiles (also backup copies such as package-lock.json.bak) - only integrity hashes inside
    re.compile(
        r"(?:^|/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Pipfile\.lock|"
        r"Gemfile\.lock|composer\.lock|Cargo\.lock|go\.sum|bun\.lockb?|uv\.lock|gradle\.lockfile|packages\.lock\.json)"
        r"(?:\.[A-Za-z0-9~]+)?$"
    ),
    re.compile(r"\.min\.(?:js|css|mjs)$|\.map$", re.IGNORECASE),
    re.compile(
        r"\.(?:png|jpe?g|gif|svg|ico|icns|webp|avif|bmp|tiff?|psd|woff2?|ttf|otf|eot|mp[34]|mov|avi|webm|flac|wav|ogg|"
        r"pdf|zip|tar|gz|tgz|bz2|xz|7z|rar|jar|war|ear|class|exe|dll|so|dylib|bin|wasm|pyc|pyo|o|a|dmg|iso|"
        r"sqlite3?|db|pack|idx|ds_store)$",
        re.IGNORECASE,
    ),
]

# Tests, fixtures, mocks, locale files and prose docs are "low-signal": the context-dependent rules
# (generic key=value, JWT, entropy) only ever produce noise there. High-precision vendor rules
# (AWS keys, private keys, GitHub tokens ...) STILL run in those files.
LOW_SIGNAL_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__|specs?|e2e|cypress|__mocks__|mocks?|fixtures?|testdata|test[_-]data|"
    r"i18n|locales?|translations?|l10n|docs?|examples?|samples?)/"
    r"|\.(?:test|spec)\.[A-Za-z0-9]+$|(?:^|/)test_[^/]+$|_test\.(?:py|go|rb|js|ts)$"
    r"|\.(?:md|markdown|rst|adoc|snap)$",
    re.IGNORECASE,
)
