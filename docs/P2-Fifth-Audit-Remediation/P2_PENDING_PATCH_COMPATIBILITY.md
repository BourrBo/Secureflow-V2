# Pending Phase 1 candidate compatibility

The historical Phase 1 candidate failed exact context matching in one provider import hunk because the patch contained a replacement character where the actual source has an em dash. The v5 candidate updates the context against the verified Phase 7 protected route files. The original patch and both shared target files are preserved in the application.

The candidate was applied only to newly copied files outside the delivery. Five synthetic checks covered main-route verified digest and attribution, 422 malformed input before persistence, 503 when no approved resolver is available, unchanged disabled fallback and the existing scoped provider path. No private registry or operational resolver was used. Integrator review must bind the main-route resolver to the caller’s authorized registry scope and cover real private-provider behavior before application. Default-disabled host behavior remains the rollback boundary. Both other historical pending patches stay unchanged and await their owners.

[Context application](evidence/patch-applicability.log) · [Candidate results](evidence/patch-candidate.log)
