"""Versioned, explainable finding risk score for the first SecureFlow release.

This is an observed-finding score, not a breach probability. Project exposure,
business criticality and data sensitivity are included only when explicitly
declared; unknown values are omitted from the normalized weighted score.
"""

RISK_SCORE_VERSION = "2.0"

_SEVERITY = {"CRITICAL": 100.0, "HIGH": 75.0, "MEDIUM": 50.0, "LOW": 25.0, "INFO": 10.0}
_WEIGHTS = {
    "severity": 0.25,
    "cvss": 0.20,
    "epss": 0.20,
    "cisa_kev": 0.20,
    "internet_exposure": 0.05,
    "asset_criticality": 0.05,
    "data_sensitivity": 0.05,
}


def compute_risk(data: dict, context: dict | None = None) -> dict:
    """Compute a 0-100 score and return the signal breakdown and version."""
    factors: dict[str, float | bool | None] = {
        "severity": _SEVERITY.get(str(data.get("severity") or "").upper()),
        "cvss": None,
        "epss": None,
        "cisa_kev": None,
        "internet_exposure": None,
        "asset_criticality": None,
        "data_sensitivity": None,
    }
    context = context or {}
    try:
        cvss = float(data.get("cvss"))
        if 0 <= cvss <= 10:
            factors["cvss"] = cvss * 10
    except (TypeError, ValueError):
        pass
    try:
        epss = float(data.get("epss_score"))
        if 0 <= epss <= 1:
            factors["epss"] = epss * 100
    except (TypeError, ValueError):
        pass
    kev_status = data.get("kev_status")
    if kev_status == "listed":
        factors["cisa_kev"] = 100.0
    elif kev_status == "not_listed":
        factors["cisa_kev"] = 0.0

    exposure = context.get("internet_exposure")
    if exposure in {"public", "restricted", "internal"}:
        factors["internet_exposure"] = {"public": 100.0, "restricted": 55.0, "internal": 0.0}[exposure]
    criticality = context.get("business_criticality")
    if criticality in {"critical", "high", "medium", "low"}:
        factors["asset_criticality"] = {"critical": 100.0, "high": 75.0, "medium": 50.0, "low": 25.0}[criticality]
    sensitivity = context.get("data_sensitivity")
    if sensitivity in {"restricted", "confidential", "internal", "public"}:
        factors["data_sensitivity"] = {"restricted": 100.0, "confidential": 75.0, "internal": 40.0, "public": 0.0}[sensitivity]

    available = [(name, value) for name, value in factors.items() if isinstance(value, (float, int))]
    if not available:
        return {"risk_score": None, "risk_score_version": RISK_SCORE_VERSION, "risk_factors": factors}
    weight_sum = sum(_WEIGHTS[name] for name, _ in available)
    score = round(sum(float(value) * _WEIGHTS[name] for name, value in available) / weight_sum, 1)
    return {"risk_score": score, "risk_score_version": RISK_SCORE_VERSION, "risk_factors": factors}
