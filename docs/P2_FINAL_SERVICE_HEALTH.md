# Final local service health

This document records the v3 service recovery. All six v4 before and after checks returned HTTP 200 and the original running container IDs matched. [v4 replay health](P2_THIRD_AUDIT_REGRESSION_EVIDENCE.md#environment).

On December 4, 2026, the original frontend and API ports had no listeners. Both pre-existing Supabase stacks answered on their Auth and Studio ports. The surviving frontend and API logs showed earlier successful startup and provided no reliable evidence of why the listeners went away.

The development frontend and API were restarted from an isolated copy of the prior audited development source, using the original loopback ports and the existing `secureflow-p2-local` development database. P2 activation remained disabled. The live integrated verification ran on separate browser and API ports with an audit-only Supabase fixture. After verification, the seven audit fixture containers were stopped. Both pre-existing Supabase stacks retained their 20 running container IDs. No migrations were applied to either pre-existing stack.

| Service | URL | Final check |
| --- | --- | --- |
| Development frontend | `http://127.0.0.1:5173/login` | HTTP 200 |
| Development API | `http://127.0.0.1:8000/health` | HTTP 200 |
| Original development Auth | `http://127.0.0.1:54321/auth/v1/health` | HTTP 200 |
| Original development Studio | `http://127.0.0.1:54323` | HTTP 200 |
| Existing closure Auth | `http://127.0.0.1:54421/auth/v1/health` | HTTP 200 |
| Existing closure Studio | `http://127.0.0.1:54423` | HTTP 200 |

The restored services are running as local development processes. The authenticated browser smoke used disposable accounts on the isolated audit fixture. [HTTP checks](P2_NATIVE_CLOSURE_EVIDENCE/service-health.log) · [Audit fixture shutdown](P2_NATIVE_CLOSURE_EVIDENCE/owned-containers-stopped.txt) · [Browser verification](P2_FINAL_TEST_EVIDENCE.md#authenticated-browser)
