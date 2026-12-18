# Container evidence

An installed component in a scoped container finding supports IMAGE_COMPONENT_PRESENT. A deployment or runtime receipt must name the immutable image digest and an existing scanner SBOM in the exact scan. The SBOM must link the finding and identify the matching image. A wrong digest or deleted SBOM falls back to recorded presence. A customer BOM cannot establish this binding. The pending Phase 1 shared-route patch remains owner-gated. [Live local digest and deletion verification](test_phase4_receipt_integrity.py)
