from datetime import UTC, datetime
from typing import Literal
from urllib.parse import urlsplit

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    field_validator,
)

from p2.advisory_identity import release_identity
from p2.phase01.evidence import canonical_purl
from p2.phase05.osv_metadata import timestamp_isoformat

SignalKind = Literal[
    "malicious_package", "typosquat", "slopsquat", "license_policy", "abandoned_package"
]


class Signal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    kind: SignalKind
    product: str = Field(max_length=512)
    source_url: str = Field(max_length=2048)
    observed_at: AwareDatetime
    evidence: str = Field(min_length=1, max_length=1000)
    _fraction_tail: str = PrivateAttr(default="")

    def with_timestamp_precision(self, tail: str) -> "Signal":
        self._fraction_tail = tail
        return self

    def exact_observation(self) -> datetime | str:
        if not self._fraction_tail:
            return self.observed_at
        return timestamp_isoformat((self.observed_at, self._fraction_tail))

    @field_validator("product")
    @classmethod
    def normalize_product(cls, product: str) -> str:
        return canonical_purl(product)


def source_host(value: str) -> str | None:
    if any(ord(char) <= 32 or ord(char) == 127 for char in value):
        return None
    try:
        url = urlsplit(value)
        if (
            url.scheme != "https"
            or url.username
            or url.password
            or url.port not in {None, 443}
            or url.query
            or url.fragment
        ):
            return None
        return url.hostname
    except ValueError:
        return None


def select_signals(
    records: list[Signal],
    purls: set[str],
    trusted_hosts: dict[str, set[str]],
    now: datetime | None = None,
    *,
    malicious_pairs: set[tuple[str, str]] | None = None,
) -> list[Signal]:
    now = now or datetime.now(UTC)
    confirmed_malicious = malicious_pairs or set()
    selected: dict[tuple[str, str, str], Signal] = {}
    subjects = {release_identity(purl) for purl in purls}
    for record in records:
        try:
            identity = release_identity(record.product)
        except ValueError:
            continue
        if (
            identity not in subjects
            or record.observed_at > now
            or not record.evidence.strip()
        ):
            continue
        host = source_host(record.source_url)
        if host is None:
            continue
        if record.kind == "malicious_package":
            if (record.product, record.source_url) not in confirmed_malicious:
                continue
        elif host not in trusted_hosts.get(record.kind, set()):
            continue
        key = identity, record.kind, record.source_url
        previous = selected.get(key)
        if previous is None or (record.observed_at, record.evidence) > (
            previous.observed_at,
            previous.evidence,
        ):
            selected[key] = record
    return [selected[key] for key in sorted(selected)]
