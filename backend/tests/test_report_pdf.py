"""PDF report fixes: watermark on top but faint, wrapped Target cells,
file:line, real code, no CWE-000 placeholder, false positives excluded."""

import re

import pymupdf
import pytest

from services.report_service import generate_pdf_report

LONG_TARGET = "https://github.com/bridgecrewio/terragoat/" + "very/long/path/segment/" * 6


def _finding(**kw):
    base = {
        "title": "keyvault-content-type-for-secret", "severity": "MEDIUM",
        "file": "terraform/azure/key_vault.tf", "line": 12,
        "description": "Key vault Secret should have a content type set",
        "rule": "r", "cwe": "CWE-000", "owasp": "A05:2021", "scanner": "semgrep",
        "cve": "N/A", "epss_score": "N/A", "iso27001_control": "8.28",
        "code_context": [
            {"ln": 11, "code": '  name = "app"', "highlight": False},
            {"ln": 12, "code": "  value = var.secret  # <tag> & stuff", "highlight": True},
        ],
    }
    base.update(kw)
    return base


@pytest.fixture(scope="module")
def pdf():
    data = generate_pdf_report(
        findings=[_finding(), _finding(title="fp-one", status="False Positive", file="zzz_fp_file.py")],
        scan_type="sast", repo_label=LONG_TARGET,
    )
    return pymupdf.open(stream=data, filetype="pdf")


def _all_text(doc):
    return "\n".join(p.get_text() for p in doc)


def test_line_number_is_shown_with_the_path(pdf):
    assert "terraform/azure/key_vault.tf:12" in _all_text(pdf)


def test_vulnerable_code_is_shown_and_xml_special_chars_survive(pdf):
    t = _all_text(pdf)
    assert "Vulnerable Code" in t and "var.secret" in t and "<tag>" in t


def test_cwe_000_placeholder_never_printed(pdf):
    assert "CWE-000" not in _all_text(pdf)


def test_false_positive_findings_are_left_out(pdf):
    t = _all_text(pdf)
    assert "zzz_fp_file.py" not in t and "fp-one" not in t


def test_generic_filler_recommendation_is_gone(pdf):
    assert "Remediate per the referenced standard" not in _all_text(pdf)


def test_long_target_wraps_inside_page_instead_of_overflowing(pdf):
    page_width = pdf[0].rect.width
    for page in pdf:
        for block in page.get_text("blocks"):
            assert block[2] <= page_width + 1, f"text block runs off the page: {block[4][:60]!r}"
    # and every piece of the URL is actually present (wrapped, not clipped)
    flat = re.sub(r"\s+", "", _all_text(pdf))
    assert "bridgecrewio/terragoat" in flat


def _finding_page(doc):
    for p in doc:
        if "Vulnerable Code" in p.get_text():
            return p
    raise AssertionError("no finding page")


def test_watermark_is_drawn_after_content_and_is_translucent(pdf):
    page = _finding_page(pdf)
    stream = page.read_contents().decode("latin-1")
    wm = stream.index("(CONFIDENTIAL)")
    assert stream.rindex("Vulnerable Code") < wm, "watermark must be painted AFTER the table (on top)"

    # the graphics state active when the watermark is drawn must be translucent
    last_gs = re.findall(r"/(\w+) gs", stream[:wm])[-1]
    xref = page.xref
    res = pdf.xref_get_key(xref, "Resources/ExtGState/" + last_gs + "/ca")
    assert res[0] in ("int", "real", "float"), res
    assert 0 < float(res[1]) <= 0.25, f"watermark alpha too strong: {res}"


def test_cover_page_has_no_watermark(pdf):
    assert "(CONFIDENTIAL)" not in pdf[0].read_contents().decode("latin-1")


def test_watermark_does_not_hide_table_text(pdf):
    page = _finding_page(pdf)
    # rasterise and check the darkest watermark pixel over blank paper is very light
    pix = page.get_pixmap(dpi=60)
    # bottom-left quadrant of the page is empty paper where the stamp passes
    region = pymupdf.IRect(0, int(pix.height * 0.62), int(pix.width * 0.45), int(pix.height * 0.85))
    sub = pymupdf.Pixmap(pix, 0)  # copy
    darkest = 255
    for y in range(region.y0, region.y1, 3):
        for x in range(region.x0, region.x1, 3):
            darkest = min(darkest, min(sub.pixel(x, y)[:3]))
    assert darkest > 200, f"watermark too dark ({darkest}); it would obscure content"


def test_sca_report_shows_versions_declaration_line_and_specific_fix():
    sca = {
        "title": "zod", "severity": "HIGH", "file": "secureflow/package-lock.json", "line": 9,
        "description": "zod: DoS", "rule": "CVE-2023-54404", "cve": "CVE-2023-54404", "cwe": "CWE-770",
        "scanner": "trivy", "installed_version": "3.22.0", "fixed_version": "3.22.3", "cvss": 7.5,
        "iso27001_control": "8.8",
        "recommendation": "Upgrade zod from 3.22.0 to 3.22.3 or later, then regenerate the lockfile and re-scan.",
        "code_context": [{"ln": 9, "code": '"node_modules/zod": {', "highlight": True},
                         {"ln": 10, "code": '"version": "3.22.0",', "highlight": False}],
    }
    data = generate_pdf_report(findings=[sca], scan_type="sca", repo_label="https://github.com/x/y.git")
    doc = pymupdf.open(stream=data, filetype="pdf")
    text = re.sub(r"\s+", " ", _all_text(doc))
    assert "Installed Version" in text and "3.22.0" in text
    assert "Fixed Version" in text and "3.22.3" in text
    assert "Dependency Declaration" in text and "node_modules/zod" in text
    assert "secureflow/package-lock.json:9" in text
    assert "Upgrade zod from 3.22.0 to 3.22.3 or later" in text


def test_sast_finding_has_no_version_rows(pdf):
    t = _all_text(pdf)
    assert "Installed Version" not in t and "Fixed Version" not in t
