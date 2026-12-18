# SPDX-License-Identifier: Apache-2.0
# Derived from Apache Maven ComparableVersion 3.9.11, copyright The Apache
# Software Foundation. This Python adaptation handles Depsentry's ASCII input
# profile. See MAVEN-LICENSE and MAVEN-NOTICE alongside this file.

"""Apache Maven 3.9.11 release precedence for concrete ASCII versions."""

from dataclasses import dataclass
from functools import total_ordering
from itertools import zip_longest

_QUALIFIERS = ("alpha", "beta", "milestone", "rc", "snapshot", "", "sp")
_QUALIFIER_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
_NUMBERED_ALIASES = {"a": "alpha", "b": "beta", "m": "milestone"}


@dataclass(frozen=True, order=True)
class _Number:
    width_class: int
    value: int


def _number(token: str) -> _Number:
    # ComparableVersion keeps the original width of all-zero numeric items.
    digits = token.lstrip("0") or token
    width = len(digits)
    width_class = 0 if width <= 9 else 1 if width <= 18 else 2
    return _Number(width_class, int(digits))


def _item(
    token: str, is_digit: bool, *, followed_by_digit: bool = False
) -> _Number | str:
    if is_digit:
        return _number(token)
    if followed_by_digit:
        token = _NUMBERED_ALIASES.get(token, token)
    return _QUALIFIER_ALIASES.get(token, token)


def _normalize(items: list) -> tuple:
    normalized = [
        _normalize(item) if isinstance(item, list) else item for item in items
    ]
    for index in range(len(normalized) - 1, -1, -1):
        item = normalized[index]
        if item in ("", ()) or (isinstance(item, _Number) and item.value == 0):
            del normalized[index]
        elif not isinstance(item, tuple):
            break
    return tuple(normalized)


def _parse(version: str) -> tuple:
    root: list = []
    items = root
    start = 0
    is_digit = False

    def descend() -> None:
        nonlocal items
        child: list = []
        items.append(child)
        items = child

    for index, char in enumerate(version):
        if char in ".-":
            items.append(
                _item(version[start:index], is_digit) if start < index else _number("0")
            )
            start = index + 1
            if char == "-":
                descend()
            continue
        digit = char.isdigit()
        if digit != is_digit and index > start:
            if digit and items:
                # Numeric runs after dot-separated qualifiers form the same
                # nested qualifier group as the equivalent hyphenated form.
                descend()
            items.append(_item(version[start:index], is_digit, followed_by_digit=digit))
            descend()
            start = index
        is_digit = digit

    if start < len(version):
        if not is_digit and items:
            descend()
        items.append(_item(version[start:], is_digit))
    return _normalize(root)


def _qualifier_key(qualifier: str) -> tuple[int, str]:
    if qualifier in _QUALIFIERS:
        return _QUALIFIERS.index(qualifier), ""
    return len(_QUALIFIERS), qualifier


def _sign(left, right) -> int:
    return (left > right) - (left < right)


_ITEM_ORDER = {str: 0, tuple: 1, _Number: 2}


def _compare(left, right) -> int:
    if left is None:
        return 0 if right is None else -_compare(right, None)
    if right is None:
        if isinstance(left, _Number):
            return _sign(left.value, 0)
        if isinstance(left, str):
            return _sign(_qualifier_key(left), _qualifier_key(""))
        for item in left:
            result = _compare(item, None)
            if result:
                return result
        return 0
    if type(left) is not type(right):
        return _sign(_ITEM_ORDER[type(left)], _ITEM_ORDER[type(right)])
    if isinstance(left, _Number):
        return _sign(left, right)
    if isinstance(left, str):
        return _sign(_qualifier_key(left), _qualifier_key(right))
    for left_item, right_item in zip_longest(left, right):
        result = _compare(left_item, right_item)
        if result:
            return result
    return 0


@total_ordering
class MavenVersion:
    def __init__(self, version: str) -> None:
        self._items = _parse(version.lower())

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MavenVersion):
            return NotImplemented
        return _compare(self._items, other._items) == 0

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, MavenVersion):
            return NotImplemented
        return _compare(self._items, other._items) < 0
