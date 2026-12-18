"""Apply exact SPDX deny rules to explicit AND/OR licence expressions."""

from license_expression import (
    AND,
    OR,
    ExpressionError,
    LicenseSymbol,
    LicenseWithExceptionSymbol,
    get_spdx_licensing,
)

_LICENSING = get_spdx_licensing()


def _denied(term, denied: set[str]) -> bool:
    if isinstance(term, AND):
        return any(_denied(child, denied) for child in term.args)
    if isinstance(term, OR):
        return all(_denied(child, denied) for child in term.args)
    if isinstance(term, (LicenseSymbol, LicenseWithExceptionSymbol)):
        return term.render() in denied
    return False


def expression_policy_result(expression: str, denied: set[str]) -> bool | None:
    if not expression or len(expression) > 1024:
        return None
    try:
        term = _LICENSING.parse(expression, validate=True, strict=True)
        return _denied(term, denied) if term is not None else None
    except (ExpressionError, RecursionError, ValueError):
        return None


def denied_expression(expression: str, denied: set[str]) -> bool:
    return expression_policy_result(expression, denied) is True
