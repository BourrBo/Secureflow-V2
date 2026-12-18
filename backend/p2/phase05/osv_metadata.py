"""Metadata rules shared by the P2 OSV snapshot consumers."""

import re
from datetime import UTC, datetime, timedelta

_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.([0-9]+))?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
Timestamp = tuple[datetime, str]


def osv_timestamp(value: object, *, allow_offsets: bool = False) -> Timestamp:
    """Return a UTC instant and the significant digits beyond microseconds."""
    if isinstance(value, datetime):
        offset = value.utcoffset()
        if offset is not None and (
            offset == timedelta(0)
            or (allow_offsets and not offset % timedelta(minutes=1))
        ):
            try:
                return value.astimezone(UTC), ""
            except OverflowError as exc:
                raise ValueError("Expected a UTC OSV timestamp") from exc
    match = _TIMESTAMP.fullmatch(value) if isinstance(value, str) else None
    if (
        match is None
        or match[2] == "-00:00"
        or (not allow_offsets and match[2] not in {"Z", "+00:00"})
    ):
        raise ValueError("Expected a UTC OSV timestamp")
    try:
        return datetime.fromisoformat(value).astimezone(UTC), (match[1] or "")[
            6:
        ].rstrip("0")
    except (ValueError, OverflowError) as exc:
        raise ValueError("Expected a UTC OSV timestamp") from exc


def timestamp_isoformat(instant: Timestamp) -> str:
    value, fraction_tail = instant
    if not fraction_tail:
        return value.isoformat()
    head, timezone = value.isoformat(timespec="microseconds").rsplit("+", 1)
    return f"{head}{fraction_tail}+{timezone}"
