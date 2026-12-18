# Service health and startup

The original frontend on 5173 and API on 8000 had no listener or HTTP response at both checkpoints. Existing Auth health on 54321 and 54421 responded. Both Studio ports returned 200 after their local redirects. The existing 22 container IDs were preserved. The project contains .env templates but no actual app .env files in the backend/frontend directories. The intended paired Auth coordinates, client public key, database role/URL, schema authorization and CORS origin for the original listeners could not be established from a verified startup record. Their unavailability has no determined root cause.

The verified isolated setup used a separate Supabase project, Auth 55021 and PostgreSQL 55022. FastAPI ran `python -m uvicorn main:app --host 127.0.0.1 --port <api-port>` from `backend`. Vite ran with `npm.cmd run dev -- --host 127.0.0.1 --port <ui-port> --strictPort` from `secureflow`. The pairs were 18134/15294 when enabled and 18135/15295 when disabled. Use the public anon key and DB endpoint from the same authorized disposable instance. Before starting the API, verify the database coordinates and rehearse the migration sequence. Set exact CORS and frontend API/Auth origins. Keep all flags false by default and test sign-in separately from `/health`.

Use `Get-NetTCPConnection -State Listen` and read the intended process startup log privately if a listener is missing. Keep secrets out of terminal transcripts and reports. The isolated run demonstrates a startup path and does not establish restoration of the original listeners.

[Before](PHASE_7_EVIDENCE/services-before.log) · [After](PHASE_7_EVIDENCE/services-after.log)
