"""SCA 'vulnerable code' = the lockfile / manifest line that pulls the
vulnerable version in. Real file layouts, no Trivy needed."""

import json

from parsers.trivy_common import advisory_references, extract_cvss_score, upgrade_recommendation
from parsers.trivy_parser import normalize_trivy_findings
from utils.dependency_locator import find_dependency_line

PACKAGE_LOCK = json.dumps({
    "name": "app", "lockfileVersion": 3,
    "packages": {
        "": {"name": "app"},
        "node_modules/zod": {"version": "3.22.0", "resolved": "https://r/zod-3.22.0.tgz"},
        "node_modules/foo/node_modules/zod": {"version": "3.20.0", "resolved": "https://r/zod-3.20.0.tgz"},
        "node_modules/@babel/core": {"version": "7.24.0"},
    },
}, indent=2)

BUN_LOCK = '''{
  "lockfileVersion": 1,
  "packages": {
    "zod": ["zod@3.22.0", "", {}, "sha512-abc"],
    "js-yaml": ["js-yaml@4.1.0", "", {}, "sha512-def"],
  }
}'''


def _line_of(text, needle):
    return next(i + 1 for i, l in enumerate(text.splitlines()) if needle in l)


def test_package_lock_picks_the_entry_with_the_matching_version():
    lines = PACKAGE_LOCK.splitlines()
    assert find_dependency_line(lines, "p/package-lock.json", "zod", "3.22.0") == _line_of(PACKAGE_LOCK, '"node_modules/zod"')
    assert find_dependency_line(lines, "p/package-lock.json", "zod", "3.20.0") == _line_of(PACKAGE_LOCK, "node_modules/foo/node_modules/zod")


def test_package_lock_scoped_package():
    lines = PACKAGE_LOCK.splitlines()
    assert find_dependency_line(lines, "package-lock.json", "@babel/core", "7.24.0") == _line_of(PACKAGE_LOCK, "@babel/core")


def test_bun_lock():
    lines = BUN_LOCK.splitlines()
    assert find_dependency_line(lines, "secureflow/bun.lock", "js-yaml", "4.1.0") == _line_of(BUN_LOCK, '"js-yaml@4.1.0"')


def test_requirements_txt_normalises_names_and_ignores_comments():
    lines = ["# gitpython==1.0", "requests==2.0", "GitPython>=3.1.0", "uvicorn[standard]==0.30"]
    assert find_dependency_line(lines, "backend/requirements.txt", "gitpython", "3.1.0") == 3
    assert find_dependency_line(lines, "backend/requirements.txt", "uvicorn", "0.30") == 4


def test_yarn_lock():
    text = 'left-pad@^1.0.0:\n  version "1.3.0"\n  resolved "x"\n\nzod@^3.0.0:\n  version "3.22.0"\n'
    assert find_dependency_line(text.splitlines(), "yarn.lock", "zod", "3.22.0") == 5


def test_not_found_returns_zero_not_a_guess():
    assert find_dependency_line(PACKAGE_LOCK.splitlines(), "package-lock.json", "does-not-exist", "1.0.0") == 0
    assert find_dependency_line([], "package-lock.json", "zod", "1") == 0


def test_trivy_findings_carry_line_snippet_versions_and_a_specific_fix(tmp_path):
    (tmp_path / "secureflow").mkdir()
    (tmp_path / "secureflow" / "package-lock.json").write_text(PACKAGE_LOCK, encoding="utf-8")
    data = {"Results": [{"Target": "secureflow/package-lock.json", "Type": "npm", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-2023-54404", "PkgName": "zod", "InstalledVersion": "3.22.0",
        "FixedVersion": "3.22.3", "Severity": "HIGH", "Title": "zod: DoS",
        "CweIDs": ["CWE-770"], "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2023-54404",
        "References": ["https://github.com/x/y/advisories/1", "javascript:alert(1)"],
        "CVSS": {"ghsa": {"V3Score": 5.9}, "nvd": {"V3Score": 7.5}}, "SeveritySource": "nvd",
    }]}]}
    from unittest.mock import patch
    with patch("parsers.trivy_parser.get_epss_scores", return_value={}):
        f = normalize_trivy_findings(data, base_dir=str(tmp_path))[0]
    assert f["line"] == _line_of(PACKAGE_LOCK, '"node_modules/zod"')
    assert any(r["highlight"] and "node_modules/zod" in r["code"] for r in f["code_context"])
    assert any("3.22.0" in r["code"] for r in f["code_context"])         # version line is in the snippet
    assert f["installed_version"] == "3.22.0" and f["fixed_version"] == "3.22.3"
    assert "Upgrade zod from 3.22.0 to 3.22.3 or later" in f["recommendation"]
    assert f["references"][0] == "https://avd.aquasec.com/nvd/cve-2023-54404"
    assert not any(r.startswith("javascript:") for r in f["references"])
    assert f["cvss"] == 7.5                                              # the source the severity came from


def test_trivy_without_base_dir_behaves_as_before():
    data = {"Results": [{"Target": "package-lock.json", "Type": "npm", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-1", "PkgName": "zod", "InstalledVersion": "1", "Severity": "LOW"}]}]}
    from unittest.mock import patch
    with patch("parsers.trivy_parser.get_epss_scores", return_value={}):
        f = normalize_trivy_findings(data)[0]
    assert f["line"] == 0 and f["code_context"] == []
    assert "No fixed release" in f["recommendation"]


def test_upgrade_recommendation_variants():
    assert "3.1.2 or later" in upgrade_recommendation("a", "3.0.0", "3.1.2")
    assert "one of the fixed releases 1.2.3, 2.0.1" in upgrade_recommendation("a", "1.0.0", "1.2.3, 2.0.1")
    assert "No fixed release" in upgrade_recommendation("a", "1.0.0", None)
    assert "No fixed release" in upgrade_recommendation("a", "1.0.0", "No fix available")


def test_cvss_falls_back_when_severity_source_has_no_v3():
    assert extract_cvss_score({"CVSS": {"redhat": {"V3Score": 6.1}}, "SeveritySource": "nvd"}) == 6.1
    assert extract_cvss_score({}) is None


def test_advisory_references_dedupes_and_limits():
    refs = advisory_references({"PrimaryURL": "https://a", "References": ["https://a", "https://b", "https://c", "https://d", "https://e"]})
    assert refs == ["https://a", "https://b", "https://c", "https://d"]
