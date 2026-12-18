"""Tests run only on an isolated proposed Phase 1 shared-file patch."""

import importlib.util
import os
from pathlib import Path

import pytest
from fastapi import HTTPException

from models.container_request import ContainerScanRequest

REF = "registry.example.invalid/fixture/image:tag"
PIN = "registry.example.invalid/fixture/image@sha256:" + "e" * 64


@pytest.fixture
def load_candidate():
    def load(name, relative):
        path=Path(os.environ["P2_V5_PATCH_COPY"])/relative
        spec=importlib.util.spec_from_file_location(name,path)
        mod=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    return load


def stub(module, monkeypatch):
    observed=[]
    def scan(reference, *, env=None, include_packages=False):
        observed.append(("scan",reference,include_packages))
        return {"ArtifactType":"container_image","ArtifactName":reference,"Results":[]}
    def project(*args,**kwargs):
        observed.append(("project",))
        return 1
    for name, fake in {
        "get_or_create_project":project, "run_container_scan":scan,
        "create_scan":lambda *args,**kwargs:2, "normalize_container_findings":lambda *_:[],
        "insert_findings":lambda *_:None, "finish_scan":lambda *_:None,
        "capture_container_evidence":lambda *x: observed.append(("legacy-capture",x[-1])),
        "capture_trivy_document":lambda *x,**kw: observed.append(("attribution",kw["requested_image"])),
    }.items():
        monkeypatch.setattr(module,name,fake)
    return observed


def test_main_positive_uses_existing_digest_scan_and_attribution(load_candidate,monkeypatch):
    app=load_candidate("p2_patch_main","backend/routes/container.py")
    evidence=stub(app,monkeypatch)
    monkeypatch.setattr(app,"build_cyclonedx_sbom",lambda *a,**kw:{})
    monkeypatch.setattr(app,"save_sbom_document",lambda *a:None)
    monkeypatch.setattr(app,"drop_false_positives",lambda x:x)
    monkeypatch.setenv("P2_CONTEXT_ENABLED","true")
    assert app.scan_container(ContainerScanRequest(image_name=REF),"fixture-owner",lambda _:PIN)==[]
    assert evidence==[("project",),("scan",PIN,True),("attribution",REF)]


@pytest.mark.parametrize(("reference","status"),[(REF+"@sha256:invalid",422),(REF,503)])
def test_main_failure_preflight_does_not_create_scan(load_candidate,monkeypatch,reference,status):
    app=load_candidate("p2_patch_main_preflight","backend/routes/container.py")
    evidence=stub(app,monkeypatch)
    monkeypatch.setenv("P2_CONTEXT_ENABLED","true")
    with pytest.raises(HTTPException) as error:
        app.scan_container(ContainerScanRequest(image_name=reference),"fixture-owner",None)
    assert error.value.status_code==status and not evidence
    assert "registry.example.invalid" not in error.value.detail


def test_disabled_main_retains_legacy_route_without_resolver(load_candidate,monkeypatch):
    app=load_candidate("p2_patch_main_disabled","backend/routes/container.py")
    evidence=stub(app,monkeypatch)
    monkeypatch.setattr(app,"build_cyclonedx_sbom",lambda *a,**kw:{})
    monkeypatch.setattr(app,"save_sbom_document",lambda *a:None)
    monkeypatch.setattr(app,"drop_false_positives",lambda x:x)
    monkeypatch.setenv("P2_CONTEXT_ENABLED","false")
    assert app.scan_container(ContainerScanRequest(image_name=REF),"fixture-owner",None)==[]
    assert evidence==[("project",),("scan",REF,False),("legacy-capture",False)]


def test_provider_candidate_preserves_authorization_and_digest_capture(load_candidate,monkeypatch):
    app=load_candidate("p2_patch_provider","backend/integrations/app.py")
    evidence=stub(app,monkeypatch)
    monkeypatch.setenv("P2_CONTEXT_ENABLED","true")
    prefix=REF.rsplit(":",1)[0]
    selected={"reference_prefix":prefix,"repository":"fixture/image","tag":"tag"}
    monkeypatch.setattr(app,"_assert",lambda org,user,scope:evidence.append(("scope",org,user,scope)))
    monkeypatch.setattr(app,"_registry_credentials",lambda *_:({"provider":"dockerhub","metadata":{"selected_image":selected}},{}))
    monkeypatch.setattr(app.registries,"trivy_env",lambda *a:{})
    monkeypatch.setattr(app.registries,"list_tags",lambda *a:[{"tag":"tag","digest":"sha256:"+"e"*64}])
    result=app.scan_registry_image(13,2,app.RegistryScanRequest(),"fixture-owner")
    assert result=={"image":REF,"findings":[]}
    assert evidence==[("scope",13,"fixture-owner","scans:run"),("project",),("scan",PIN,True),("attribution",REF)]
