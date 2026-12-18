<#
  VENDOR-SIDE: builds the customer package.  Run from the repo root in PowerShell:

      .\packaging\build-package.ps1 -Customer "Acme" -Modules sast,iac -Days 365

  Produces  .\dist\secureflow-package-<customer>\  containing:
      secureflow-backend.tar / secureflow-frontend.tar   (images)
      docker-compose.package.yml, README.md
      backend\.env.docker.example, secureflow\.env.docker.example   (NO real .env files)
      license.json                                        (signed for this customer only)
      SHA256SUMS.txt
  Needs: Docker Desktop, Python (for the license scripts), backend\license_private.key
#>
param(
  [Parameter(Mandatory)] [string]$Customer,
  [Parameter(Mandatory)] [string[]]$Modules,
  [int]$Days = 365,
  [switch]$SkipBuild
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$safe = ($Customer -replace '[^A-Za-z0-9_-]', '_')
$out  = Join-Path $root "dist\secureflow-package-$safe"

if (-not (Test-Path "$root\backend\license_private.key")) { throw "backend\license_private.key not found. Run: python backend\scripts\gen_license_keys.py" }
if (-not (Test-Path "$root\backend\config\license_pubkey.b64")) { throw "backend\config\license_pubkey.b64 missing." }

if (-not $SkipBuild) {
  docker build -f "$root\backend\Dockerfile.protected" -t secureflow-backend:protected "$root\backend"
  if ($LASTEXITCODE) { throw "backend build failed" }
  docker build -t secureflow-frontend:latest "$root\secureflow"
  if ($LASTEXITCODE) { throw "frontend build failed" }
}

Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$out\backend", "$out\secureflow" | Out-Null

docker save secureflow-backend:protected -o "$out\secureflow-backend.tar"
docker save secureflow-frontend:latest   -o "$out\secureflow-frontend.tar"

Copy-Item "$root\docker-compose.package.yml" $out
Copy-Item "$root\packaging\CUSTOMER-README.md" "$out\README.md"
Copy-Item "$root\backend\.env.docker.example" "$out\backend\"
Copy-Item "$root\secureflow\.env.docker.example" "$out\secureflow\"

Push-Location "$root\backend"
python scripts\issue_license.py --customer $Customer --modules ($Modules -join ",") --days $Days --key license_private.key --out "$out\license.json"
Pop-Location

# Sanity: no real secrets or vendor material in the package
$bad = Get-ChildItem $out -Recurse -File | Where-Object { $_.Name -in @(".env", ".env.docker", "license_private.key") }
if ($bad) { throw "Refusing to package: found $($bad.FullName -join ', ')" }

Get-ChildItem $out -Recurse -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } | ForEach-Object {
  $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
  "$h  $($_.FullName.Substring($out.Length + 1))"
} | Set-Content "$out\SHA256SUMS.txt"

Write-Host "`nPackage ready: $out"
