# Vendor guide — delivering SecureFlow to a customer (your side only, never ship this file)

## One-time setup
```powershell
cd backend
python scripts\gen_license_keys.py        # creates license_private.key + config\license_pubkey.b64
git add config\license_pubkey.b64         # public key: safe to commit
# license_private.key is gitignored/dockerignored. Back it up OFFLINE. If you lose it you
# cannot issue/renew licenses for already-delivered images; if it leaks, anyone can mint licenses.
```

## Per customer
```powershell
.\packaging\build-package.ps1 -Customer "Acme" -Modules sast,iac -Days 365
```
Modules: `sast, sca, iac, secrets, container, dast, apk, exe` (or `all`). Licences issued before `apk` / `exe` existed do not include them — re-issue to enable the APK / EXE upload scanners. Send them the folder in `dist\`.
Renewal / extra module = just issue a new `license.json` (`python scripts\issue_license.py ...`) — no new image.

## Before the first delivery, test it yourself
1. `docker load` the tars on a clean machine/VM, fill the env examples, `up -d`.
2. `GET /api/license` shows only the licensed modules; a scan of an unlicensed module returns 403 `module_not_licensed`.
3. Edit `license.json` by hand (change a module) → everything locks. Set `SECUREFLOW_LICENSE_MODE=off` in `.env.docker` → still locked (compiled in).
4. `docker run --rm -it --entrypoint sh secureflow-backend:protected -c "find /app -name '*.py'"` → must print nothing.

## Known limits (be honest with the customer and yourself)
* Compiled ≠ unbreakable. It stops copy/read/edit by normal means; a determined reverser with root can still dig.
* Clock rollback can extend an expiring license. Mitigate contractually, or move to online license checks later.
* **The frontend image currently runs the dev server with the full TypeScript source inside** (see secureflow/Dockerfile).
  Source is therefore readable in that image. Fixing it needs a production build of the frontend, which is a separate
  piece of work because the app targets a Cloudflare-style Nitro preset. Until then, treat the frontend as visible.
* Hiding tabs in the UI is cosmetic; the real enforcement is the backend (403).
