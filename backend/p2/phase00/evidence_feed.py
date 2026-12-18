"""Read locally provisioned, digest-pinned evidence. Request data never selects a file."""

import hashlib
import hmac
import json
import os
import re
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import ROUND_FLOOR, Decimal, localcontext
from pathlib import Path

from pydantic import AwareDatetime, TypeAdapter

from p2.phase05.osv_metadata import Timestamp, osv_timestamp

MAX_FEED_BYTES = 2 * 1024 * 1024
_SUBMICROSECOND = re.compile(r":[0-9]{2}[.,][0-9]{6}([0-9]+)")
_EPOCH_TEXT = re.compile(r"[+-]?[0-9]+(?:\.[0-9]+)?")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_AWARE = TypeAdapter(AwareDatetime)
_WINDOW_ERROR = "Evidence feed is expired or not yet effective"
_request_time: ContextVar[datetime | None] = ContextVar(
    "feed_request_time", default=None
)


class FeedNotYetEffective(ValueError):
    """The verified issue time is still ahead within the current clock tick."""


@dataclass(frozen=True)
class VerifiedFeed:
    records: list
    digest: str
    issued_at: datetime
    expires_at: datetime
    issued_at_fraction_tail: str = ""
    expires_at_fraction_tail: str = ""


def feed_evaluation_time() -> datetime:
    """Sample the trusted UTC clock at its native datetime resolution."""
    return datetime.now(UTC)


@contextmanager
def feed_reads_at(now: datetime):
    """Use one sampled instant throughout a related set of verified reads."""
    scope = _request_time.set(now)
    try:
        yield
    finally:
        _request_time.reset(scope)


def _epoch_timestamp(value: Decimal) -> Timestamp:
    # Preserve the legacy seconds/milliseconds convention without rounding
    # the decimal token through the JSON decoder or datetime adapter.
    shift = 3 if value.copy_abs() > 20_000_000_000 else 0
    parts = value.as_tuple()
    places = shift - parts.exponent
    if places > MAX_FEED_BYTES:
        raise ValueError("Evidence feed epoch precision exceeds the size limit")
    with localcontext() as context:
        context.prec = max(16 + places, 16 + len(parts.digits))
        context.Emin = -MAX_FEED_BYTES - 16
        seconds = value.scaleb(-shift)
        whole = seconds.to_integral_value(rounding=ROUND_FLOOR)
        fraction = format(seconds - whole, "f").partition(".")[2].rstrip("0")
    try:
        return _EPOCH + timedelta(
            seconds=int(whole), microseconds=int(fraction[:6].ljust(6, "0"))
        ), fraction[6:]
    except OverflowError as exc:
        raise ValueError("Evidence feed epoch timestamp is out of range") from exc


def _feed_timestamp(value, number: Decimal | None = None) -> Timestamp:
    # Use the same exact RFC 3339 representation as the OSV cutoff. The aware
    # adapter remains the compatibility gate for the legacy envelope spellings.
    instant = _AWARE.validate_python(value)
    if isinstance(value, (int, float)) or (
        isinstance(value, str) and _EPOCH_TEXT.fullmatch(value)
    ):
        return _epoch_timestamp(number if number is not None else Decimal(value))
    try:
        return osv_timestamp(value, allow_offsets=True)
    except ValueError:
        fraction = _SUBMICROSECOND.search(value)
        try:
            return instant.astimezone(UTC), fraction[1].rstrip("0") if fraction else ""
        except OverflowError as exc:
            raise ValueError("Evidence feed timestamp is out of range in UTC") from exc


def verified_feed(
    prefix: str, purpose: str, *, max_age: timedelta, now: datetime | None = None
) -> VerifiedFeed | None:
    path, expected = os.getenv(prefix), os.getenv(f"{prefix}_SHA256")
    if not (path or expected):
        return None
    if not path or not expected or not re.fullmatch(r"[a-fA-F0-9]{64}", expected):
        raise ValueError("Evidence feed requires a configured SHA-256 pin")
    with Path(path).open("rb") as source:
        data = source.read(MAX_FEED_BYTES + 1)
    if len(data) > MAX_FEED_BYTES:
        raise ValueError("Evidence feed exceeds the size limit")
    actual = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual, expected.lower()):
        raise ValueError("Evidence feed digest mismatch")
    envelope = json.loads(data)
    if (
        not isinstance(envelope, dict)
        or envelope.get("schema_version") != "1.0"
        or envelope.get("purpose") != purpose
        or not isinstance(envelope.get("records"), list)
        or len(envelope["records"]) > 5000
    ):
        raise ValueError("Invalid evidence feed envelope")
    issue_raw, expiry_raw = envelope.get("issued_at"), envelope.get("expires_at")
    # Only legacy numeric envelope values need a second decoding. Keep record
    # payload types unchanged for all existing consumers.
    numbers = (
        json.loads(data, parse_float=Decimal)
        if isinstance(issue_raw, float) or isinstance(expiry_raw, float)
        else {}
    )
    issued = _feed_timestamp(
        issue_raw, numbers.get("issued_at") if isinstance(issue_raw, float) else None
    )
    expires = _feed_timestamp(
        expiry_raw, numbers.get("expires_at") if isinstance(expiry_raw, float) else None
    )
    now = (now or _request_time.get() or feed_evaluation_time()).astimezone(UTC)
    current = (now, "")
    if not (now - max_age, "") <= issued < expires or (
        expires[0] - issued[0],
        expires[1],
    ) > (max_age, issued[1]):
        raise ValueError(_WINDOW_ERROR)
    # The legacy reader reported a successful response for an issue time
    # rounded down to the sampled tick. Preserve structured coverage there.
    if issued > current and issued[0] == now:
        raise FeedNotYetEffective(_WINDOW_ERROR)
    if issued > current or expires <= current:
        raise ValueError(_WINDOW_ERROR)
    return VerifiedFeed(
        envelope["records"], actual, issued[0], expires[0], issued[1], expires[1]
    )
