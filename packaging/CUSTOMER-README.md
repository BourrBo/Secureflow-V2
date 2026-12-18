# SecureFlow — installation

**Requirements:** Docker Desktop (Windows/Mac) or Docker Engine (Linux), ~4 GB free RAM, ~6 GB disk.

1. **Verify the files** (optional but recommended): compare each file's SHA256 with `SHA256SUMS.txt`
   (`Get-FileHash <file> -Algorithm SHA256` on Windows, `sha256sum -c SHA256SUMS.txt` on Linux).
2. **Load the images**
   ```powershell
   docker load -i secureflow-backend.tar
   docker load -i secureflow-frontend.tar
   ```
3. **Configure** — copy and fill in the two example files:
   ```powershell
   copy backend\.env.docker.example backend\.env.docker
   copy secureflow\.env.docker.example secureflow\.env.docker
   ```
   You need your own Supabase project (URL, anon key, database connection string). Do not share these files.
4. **Start**
   ```powershell
   docker compose -f docker-compose.package.yml up -d
   ```
5. Open **http://localhost:3000**. Backend health: http://localhost:8000/health

**Licensing:** `license.json` (next to the compose file) lists the modules you purchased and its expiry date.
Do not edit it — any change invalidates it. To renew or add modules, replace the file; no restart is needed.
Modules not in your license return *"not enabled for this installation"*.

**Access from other computers:** set `SECUREFLOW_API_URL=http://<this-server-ip>:8000` before running `up`.

**Stop:** `docker compose -f docker-compose.package.yml down`  (your data in Supabase is unaffected).
