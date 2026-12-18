# Service health

The original development UI on `127.0.0.1:5173` and API on `127.0.0.1:8000/health` did not respond on either checkpoint. The Phase 0 inspection found no active environment files in the integrated app directories and no relevant database/Auth/app connection variables in the invoking session. The original intended launch settings and cause remain unknown. Restoring those listeners safely depends on the development operator identifying the intended local database, Auth project and service configuration.

| Endpoint                        |        Before |         After |
| ------------------------------- | ------------: | ------------: |
| 5173 frontend                   | No connection | No connection |
| 8000 API health                 | No connection | No connection |
| 54321 Supabase Auth health      |           200 |           200 |
| 54323 Studio, redirect followed |           200 |           200 |
| 54421 Supabase Auth health      |           200 |           200 |
| 54423 Studio, redirect followed |           200 |           200 |

In the isolated fixture, the FastAPI command was `python -m uvicorn main:app --host 127.0.0.1 --port <audit-port>` from `backend`. Vite used `npm run dev -- --host 127.0.0.1 --port <audit-port> --strictPort` from `secureflow`, with the equivalent Node Vite command in the audit harness. The enabled pair ran on 18114/15274 and the disabled pair on 18115/15275. Local Supabase used API 54721 and DB 54722. Both browser modes passed. Use the formal handoff's setup guide and supply known local settings before launching the original ports. Only test-owned processes and the isolated audit fixtures were shut down after verification.

[Start probes](PHASE_0_EVIDENCE/services-before.log) · [End probes](PHASE_0_EVIDENCE/services-after.log) · [Browser flags](PHASE_0_EVIDENCE/browser-exits.log)
