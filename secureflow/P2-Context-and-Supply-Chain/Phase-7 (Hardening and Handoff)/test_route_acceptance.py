import csv
import os
from pathlib import Path

from fastapi.testclient import TestClient

from models.finding import Finding
from p2.phase01 import store as evidence_store
from p2.phase01.evidence import from_trivy_report
from p2.phase03.context import (
    EnvironmentObservation,
    GraphContext,
    GraphScope,
    graph_context_source,
)
from p2.phase03.paths import FindingRisk
from p2.phase04.reachability import OSV_SCANNER_VERSION, Observation
from p2.phase04.receipts import AssessmentReceipt, FindingScope, assessment_source


def test_local_supabase_scopes_every_p2_route(local_supabase_accounts, monkeypatch):
    from main import app
    from services import db_service

    owner, auth = local_supabase_accounts[0]
    _, denied = local_supabase_accounts[1]
    monkeypatch.setenv("P2_DEPSENTRY_ENABLED", "true")
    monkeypatch.setenv("P2_SIGNALS_ENABLED", "true")
    monkeypatch.delenv("P2_DEPSENTRY_SNAPSHOT", raising=False)
    monkeypatch.delenv("P2_SIGNALS_SNAPSHOT", raising=False)
    monkeypatch.delenv("P2_LICENSE_POLICY", raising=False)
    monkeypatch.delenv("P2_VEX_PUBLISHER_NAME", raising=False)
    monkeypatch.delenv("P2_VEX_PUBLISHER_NAMESPACE", raising=False)
    monkeypatch.delenv("P2_VEX_IMPORT_ENABLED", raising=False)
    client = TestClient(app)
    main_project = db_service.get_or_create_project(owner, "P2 scoped", "upload")
    other_project = db_service.get_or_create_project(
        owner, "P2 second scoped", "upload"
    )
    scan = db_service.create_scan(
        owner, main_project, "sca", initial_status="completed"
    )
    project_path = f"/api/p2/v1/projects/{main_project}"
    other_path = f"/api/p2/v1/projects/{other_project}"
    bom_path = f"/scans/{scan}/sboms"
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": "fixture",
                "bom-ref": "a",
                "purl": "pkg:npm/fixture@1.0.0",
            },
            {
                "type": "library",
                "name": "child",
                "bom-ref": "b",
                "purl": "pkg:npm/child@1.0.0",
            },
        ],
        "dependencies": [{"ref": "a", "dependsOn": ["b"]}],
    }
    try:
        response = client.post(project_path + bom_path, headers=auth, json=bom)
        assert response.status_code == 201
        digest = response.json()["digest"]
        document = f"{bom_path}/{digest}"
        review = {
            "product": "pkg:npm/fixture@1.0.0",
            "vulnerability": "CVE-2099-5555",
            "status": "fixed",
            "rationale": "Fixture evidence",
        }
        response = client.post(
            project_path + document + "/vex", json=review, headers=auth
        )
        assert response.status_code == 201
        review_id = response.json()["id"]
        assert (
            client.post(
                f"{project_path}/graph/rebuild/{scan}/{digest}", headers=auth
            ).status_code
            == 200
        )
        graph = client.get(project_path + "/graph?scanner=sca", headers=auth).json()
        assert graph["state"] == "ready"
        assert (
            client.get(project_path + "/graph?scanner=container", headers=auth).json()[
                "state"
            ]
            == "empty"
        )
        assert graph["provenance"]["sbom_digest"] == digest
        asset = next(
            node["id"] for node in graph["nodes"] if node["label"] == "fixture"
        )
        detail = client.get(
            project_path + "/graph", params={"asset": asset}, headers=auth
        ).json()
        assert detail["vex_reviews"][0]["id"] == review_id
        assert (
            client.get(project_path + f"/graph/paths/{asset}", headers=auth).json()[
                "paths"
            ][0]["evidence_level"]
            == "Potential Lead"
        )

        db_service.insert_findings(
            owner,
            scan,
            main_project,
            [
                Finding(
                    title="fixture",
                    severity="LOW",
                    scanner="trivy",
                    file="package-lock.json",
                    line=0,
                    installed_version="1.0.0",
                    description="Fixture finding",
                    rule="fixture",
                )
            ],
        )
        with db_service.get_db() as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT id FROM public.findings WHERE user_id=%s AND scan_id=%s",
                (owner, scan),
            )
            finding_id = cursor.fetchone()["id"]
        reachability = f"/findings/{finding_id}/reachability"
        assert (
            client.get(project_path + reachability, headers=auth).json()["result"][
                "status"
            ]
            == "PRESENT"
        )

        cases = [
            ("GET", "/scans/{scan_id}/sboms", bom_path, None, 200),
            ("POST", "/scans/{scan_id}/sboms", bom_path, bom, 201),
            ("GET", "/scans/{scan_id}/sboms/{digest}", document, None, 200),
            (
                "GET",
                "/scans/{scan_id}/sboms/{digest}/vex",
                document + "/vex",
                None,
                200,
            ),
            (
                "POST",
                "/scans/{scan_id}/sboms/{digest}/vex",
                document + "/vex",
                review,
                201,
            ),
            (
                "POST",
                "/scans/{scan_id}/sboms/{digest}/vex/imports",
                document + "/vex/imports",
                {},
                409,
            ),
            (
                "POST",
                "/scans/{scan_id}/sboms/{digest}/vex/{review_id}/publication",
                f"{document}/vex/{review_id}/publication",
                None,
                403,
            ),
            (
                "GET",
                "/scans/{scan_id}/sboms/{digest}/vex/{review_id}/{export_format}",
                f"{document}/vex/{review_id}/openvex",
                None,
                200,
            ),
            (
                "GET",
                "/scans/{scan_id}/sboms/{digest}/vex/{review_id}/{export_format}",
                f"{document}/vex/{review_id}/csaf",
                None,
                409,
            ),
            (
                "GET",
                "/scans/{scan_id}/sboms/{digest}/vex/{review_id}/{export_format}",
                f"{document}/vex/{review_id}/csaf-history",
                None,
                409,
            ),
            (
                "GET",
                "/scans/{scan_id}/sboms/{digest}/depsentry",
                document + "/depsentry",
                None,
                503,
            ),
            (
                "GET",
                "/scans/{scan_id}/sboms/{digest}/signals",
                document + "/signals",
                None,
                503,
            ),
            (
                "POST",
                "/graph/rebuild/{scan_id}/{digest}",
                f"/graph/rebuild/{scan}/{digest}",
                None,
                200,
            ),
            ("GET", "/graph", "/graph", None, 200),
            ("GET", "/graph", f"/graph?asset={asset}", None, 200),
            ("GET", "/graph/legacy-context", "/graph/legacy-context", None, 200),
            ("GET", "/graph/paths/{asset_id}", f"/graph/paths/{asset}", None, 200),
            ("GET", "/findings/{finding_id}/reachability", reachability, None, 200),
        ]
        route_prefix = "/api/p2/v1/projects/{project_id}"
        implemented = {
            (method.upper(), path)
            for path, operations in app.openapi()["paths"].items()
            if path.startswith(route_prefix)
            for method in operations
            if method in {"get", "post", "delete", "put", "patch"}
        }
        assert implemented == {
            (method, route_prefix + template) for method, template, *_ in cases
        }

        results = []
        for method, template, path, payload, allowed in cases:
            owner_status = client.request(
                method, project_path + path, headers=auth, json=payload
            ).status_code
            foreign_status = client.request(
                method, project_path + path, headers=denied, json=payload
            ).status_code
            anonymous_status = client.request(
                method, project_path + path, json=payload
            ).status_code
            wrong = client.request(
                method, other_path + path, headers=auth, json=payload
            )
            assert owner_status == allowed
            assert foreign_status == 404
            assert anonymous_status == 401
            expected_wrong = 404
            if path == "/graph" or path.startswith("/graph?asset="):
                assert wrong.json()["state"] == "empty"
                assert wrong.json()["nodes"] == []
                expected_wrong = 200
            if path == "/graph/legacy-context":
                assert wrong.json()["paths"] == []
                assert wrong.json()["evidence_by_finding"] == {}
                expected_wrong = 200
            assert wrong.status_code == expected_wrong
            with monkeypatch.context() as disabled:
                disabled.setenv("P2_CONTEXT_ENABLED", "false")
                response = client.request(
                    method, project_path + path, headers=auth, json=payload
                )
            assert response.status_code == 404
            assert response.json()["detail"] == "P2 context is disabled"
            variant = path.rsplit("/", 1)[-1] if "{export_format}" in template else ""
            if "?" in path:
                variant = "lazy asset expansion"
            results.append(
                (
                    method,
                    route_prefix + template,
                    variant,
                    anonymous_status,
                    owner_status,
                    wrong.status_code,
                    foreign_status,
                    response.status_code,
                )
            )

        with monkeypatch.context() as disabled:
            disabled.setenv("P2_CONTEXT_ENABLED", "false")
            assert client.get("/health").status_code == 200
            assert client.get("/api/projects", headers=auth).status_code == 200
        if receipt := os.getenv("P2_PHASE7_ROUTE_RECEIPT"):
            with Path(receipt).open("w", encoding="utf-8", newline="") as handle:
                writer = csv.writer(handle, lineterminator="\n")
                writer.writerow(
                    (
                        "method",
                        "route",
                        "variant",
                        "unauthenticated",
                        "owner",
                        "same_owner_other_project",
                        "unrelated_authenticated",
                        "p2_disabled",
                    )
                )
                writer.writerows(results)
        scanner_doc = from_trivy_report(
            {
                "Results": [
                    {"Packages": [{"Identifier": {"PURL": "pkg:npm/fixture@1.0.0"}}]}
                ]
            },
            "0.73.0",
            finding_ids={"pkg:npm/fixture@1.0.0": [finding_id]},
        )
        assert evidence_store.save_document(owner, main_project, scan, scanner_doc)
        assert (
            client.post(
                f"{project_path}/graph/rebuild/{scan}/{scanner_doc.digest}",
                headers=auth,
            ).status_code
            == 200
        )
        filtered = client.get(
            project_path + "/graph?severity=LOW&reachability=PRESENT", headers=auth
        ).json()
        assert len(filtered["nodes"]) == 1
        assert (
            client.get(project_path + "/graph?severity=HIGH", headers=auth).json()[
                "nodes"
            ]
            == []
        )
        scoped_asset = filtered["nodes"][0]["id"]

        class Source:
            scope = GraphScope(owner, main_project, scan, scanner_doc.digest)

            def for_snapshot(self, scope):
                return GraphContext(
                    self.scope,
                    risks=(FindingRisk(finding_id, 55, "fixture-risk-v1", True),),
                    environments={
                        scoped_asset: EnvironmentObservation(
                            "staging", "fixture:environment"
                        )
                    },
                )

        provider = Source()
        app.dependency_overrides[graph_context_source] = lambda: provider
        context = client.get(
            project_path + "/graph?environment=staging&kev=true", headers=auth
        ).json()
        assert [node["id"] for node in context["nodes"]] == [scoped_asset]
        assert context["environment_options"] == ["staging"]

        class Assessment:
            def for_finding(self, scope):
                return AssessmentReceipt(
                    FindingScope(owner, main_project, scan, finding_id, "sca"),
                    "call_analysis",
                    Observation(
                        "REACHABLE",
                        "OSV-Scanner",
                        OSV_SCANNER_VERSION,
                        "fixture:go",
                        True,
                    ),
                    language="go",
                )

        app.dependency_overrides[assessment_source] = Assessment
        confirmed = client.get(
            project_path
            + "/graph?reachability=REACHABLE&assessment_mode=evidence_backed",
            headers=auth,
        )
        assert [node["id"] for node in confirmed.json()["nodes"]] == [scoped_asset]
        passive = client.get(
            project_path + "/graph?assessment_mode=passive", headers=auth
        )
        assert not passive.json()["nodes"]
        inspector = client.get(
            project_path + f"/graph?asset={scoped_asset}", headers=auth
        ).json()
        assert (
            inspector["selected_environment"]["evidence_ref"] == "fixture:environment"
        )
        assert inspector["selected_risk"][0]["score_version"] == "fixture-risk-v1"
        provider.scope = GraphScope(owner, other_project, scan, scanner_doc.digest)
        assert (
            client.get(
                project_path + "/graph?environment=staging&kev=true", headers=auth
            ).json()["nodes"]
            == []
        )
    finally:
        app.dependency_overrides.pop(graph_context_source, None)
        app.dependency_overrides.pop(assessment_source, None)
        with db_service.get_db() as connection, connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM sf_p2.sbom_documents WHERE user_id=%s AND project_id=%s",
                (owner, main_project),
            )
