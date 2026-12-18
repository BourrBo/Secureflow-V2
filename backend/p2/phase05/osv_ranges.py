"""Conservative interpretation of OSV release ranges."""

from dataclasses import dataclass

from semantic_version import Version


def version_precedence(value: str) -> Version:
    parsed = Version(value)
    return Version(str(parsed).partition("+")[0])


@dataclass(frozen=True)
class Interval:
    introduced: str
    end: str | None
    inclusive: bool

    def contains(self, version, precedence=version_precedence) -> bool:
        if self.introduced != "0" and version < precedence(self.introduced):
            return False
        if self.end is None:
            return True
        boundary = precedence(self.end)
        return version <= boundary if self.inclusive else version < boundary


def interval_union(intervals: set[Interval], precedence) -> tuple[Interval, ...]:
    """Combine parsed overlapping ranges within one package and version scheme."""
    if len(intervals) < 2:
        return tuple(intervals)
    boundaries = {
        value: precedence(value)
        for row in intervals
        for value in (row.introduced, row.end)
        if value is not None and value != "0"
    }

    def lower(row):
        return row.introduced != "0", boundaries.get(row.introduced), row.introduced

    def upper(row):
        return (
            row.end is None,
            precedence("0") if row.end == "0" else boundaries.get(row.end),
            row.inclusive,
        )

    ordered = sorted(intervals, key=lambda row: (lower(row), upper(row), row.end or ""))
    result = [ordered[0]]
    for row in ordered[1:]:
        first = result[-1]
        if (
            first.end is not None
            and row.introduced != "0"
            and lower(row)[1] > upper(first)[1]
        ):
            result.append(row)
            continue
        if upper(row) > upper(first):
            result[-1] = Interval(first.introduced, row.end, row.inclusive)
    return tuple(result)


def interval_signature(intervals: set[Interval], precedence) -> tuple[tuple, ...]:
    """Describe covered intervals using comparable native boundaries."""
    return tuple(
        (
            None if row.introduced == "0" else precedence(row.introduced),
            None if row.end is None else precedence(row.end),
            row.inclusive if row.end is not None else False,
        )
        for row in interval_union(intervals, precedence)
    )


def semver_intervals(record: dict) -> tuple[Interval, ...]:
    return release_intervals(record, "SEMVER", version_precedence)


def release_intervals(record: dict, kind: str, precedence) -> tuple[Interval, ...]:
    if (
        not isinstance(record, dict)
        or record.get("type") != kind
        or not isinstance(record.get("events"), list)
        or not 0 < len(record["events"]) <= 1000
    ):
        raise ValueError("Expected a supported release event list")
    markers = []
    limits = []
    for entry in record["events"]:
        if not isinstance(entry, dict) or len(entry) != 1:
            raise ValueError("Expected one field per range event")
        action, raw = next(iter(entry.items()))
        if action not in {
            "introduced",
            "fixed",
            "last_affected",
            "limit",
        } or not isinstance(raw, str):
            raise ValueError("Invalid range event")
        if action == "limit":
            limits.append((None if raw == "*" else precedence(raw), raw))
            continue
        marker = None if action == "introduced" and raw == "0" else precedence(raw)
        markers.append((marker, action, raw))
    if {"fixed", "last_affected"} <= {action for _, action, _ in markers}:
        raise ValueError("Ambiguous range boundaries")
    # Limits are alternative exclusive upper bounds in OSV. With a total
    # release order their union ends at the largest bound (or infinity).
    cap, cap_raw = (
        max(limits, key=lambda item: item[0])
        if limits and all(key is not None for key, _ in limits)
        else (None, None)
    )

    intervals = []
    opened = None
    previous = None
    for marker, action, raw in sorted(
        markers,
        key=lambda item: (item[0] is not None, item[0], item[1] != "introduced"),
    ):
        single_release = action == "last_affected" and previous == (
            marker,
            "introduced",
        )
        if previous is not None and marker == previous[0] and not single_release:
            raise ValueError("Repeated boundary")
        previous = (marker, action)
        if action == "introduced" and opened is None:
            opened = raw
        elif action != "introduced" and opened is not None:
            end, inclusive = raw, action == "last_affected"
            if cap is not None and cap <= marker:
                end, inclusive = cap_raw, False
            intervals.append(Interval(opened, end, inclusive))
            opened = None
        else:
            raise ValueError("Unpaired range event")
    if opened is not None:
        intervals.append(Interval(opened, cap_raw, False))
    intervals = [
        interval
        for interval in intervals
        if interval.end is None
        or interval.introduced == "0"
        or precedence(interval.introduced) < precedence(interval.end)
        or (
            interval.inclusive
            and precedence(interval.introduced) == precedence(interval.end)
        )
    ]
    if not intervals:
        raise ValueError("No affected interval")
    return tuple(intervals)
