param(
    [Parameter(Mandatory)] [string] $WorkDir,
    [Parameter(Mandatory)] [string] $SupabaseCli,
    [Parameter(Mandatory)] [string] $Python,
    [ValidateSet('schema', 'test', 'backend', 'frontend', 'build', 'export')] [string] $Mode = 'test'
)

$ErrorActionPreference = 'Stop'
$phase = Split-Path -Parent $PSScriptRoot
$p2 = Split-Path -Parent $phase
$frontend = Split-Path -Parent $p2
$repo = Split-Path -Parent $frontend
$container = 'supabase_db_secureflow-p2-local'

$statusJson = & $SupabaseCli --workdir $WorkDir status -o json 2>$null
if ($LASTEXITCODE -ne 0) { throw 'The local Supabase stack is unavailable.' }
$status = $statusJson | ConvertFrom-Json
foreach ($endpoint in @($status.API_URL, $status.DB_URL)) {
    $uri = [Uri]$endpoint
    if (!$uri.IsLoopback) { throw 'Supabase reported an endpoint outside loopback.' }
}
if (([Uri]$status.API_URL).Port -ne 54321 -or ([Uri]$status.DB_URL).Port -ne 54322) {
    throw 'Unexpected local stack ports.'
}

$localEnvironment = @{
    DATABASE_URL = $status.DB_URL
    INTEGRATIONS_DATABASE_URL = $status.DB_URL
    SUPABASE_URL = $status.API_URL
    SUPABASE_ANON_KEY = $status.ANON_KEY
    PYTHON_DOTENV_DISABLED = '1'
    PYTHONDONTWRITEBYTECODE = '1'
    APP_ENV = 'development'
    P2_CONTEXT_ENABLED = 'true'
    ZAP_AUTOSTART = 'false'
    CORS_EXTRA_ORIGINS = 'http://127.0.0.1:5173'
    VITE_SUPABASE_URL = $status.API_URL
    VITE_SUPABASE_ANON_KEY = $status.ANON_KEY
    VITE_API_URL = 'http://127.0.0.1:8000'
    VITE_P2_CONTEXT_ENABLED = 'true'
}
if ($Mode -eq 'test') {
    $localEnvironment.P2_LOCAL_SUPABASE_SERVICE_ROLE = $status.SERVICE_ROLE_KEY
}
$trivyPath = Join-Path (Split-Path -Parent $WorkDir) 'trivy-release'
if (Test-Path -LiteralPath (Join-Path $trivyPath 'trivy.exe')) {
    $localEnvironment.Path = "$trivyPath;$env:Path"
    $localEnvironment.TRIVY_CACHE_DIR = Join-Path $WorkDir 'trivy-cache'
}

$previousEnvironment = @{}
foreach ($entry in $localEnvironment.GetEnumerator()) {
    $previousEnvironment[$entry.Key] = [Environment]::GetEnvironmentVariable($entry.Key, 'Process')
    [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value, 'Process')
}

try {
  switch ($Mode) {
    'schema' {
        $files = @(
            (Join-Path $PSScriptRoot 'provisional_core.sql'),
            (Join-Path $PSScriptRoot 'provisional_auxiliary.sql')
        )
        $files += @(Get-ChildItem -LiteralPath $p2 -Directory | Sort-Object Name | ForEach-Object {
            $migrations = Join-Path $_.FullName 'migrations'
            if (Test-Path -LiteralPath $migrations) {
                Get-ChildItem -LiteralPath $migrations -Filter '*.sql' -File | Sort-Object Name |
                    Select-Object -ExpandProperty FullName
            }
        })
        foreach ($file in $files) {
            Get-Content -LiteralPath $file -Raw | docker exec -i $container psql -X -q -v ON_ERROR_STOP=1 -U postgres -d postgres
            if ($LASTEXITCODE -ne 0) { throw "Local schema failed for $(Split-Path -Leaf $file)." }
        }
    }
    'test' {
        Push-Location (Join-Path $repo 'backend')
        try {
            & $Python -m pytest -q -s --tb=short tests $p2
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } finally { Pop-Location }
    }
    'backend' {
        Push-Location (Join-Path $repo 'backend')
        try { & $Python -m uvicorn main:app --host 127.0.0.1 --port 8000 } finally { Pop-Location }
    }
    'frontend' {
        Push-Location $frontend
        try { npm.cmd run dev -- --host 127.0.0.1 --port 5173 --strictPort } finally { Pop-Location }
    }
    'build' {
        Push-Location $frontend
        try {
            npm.cmd run typecheck
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            npm.cmd run build
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } finally { Pop-Location }
    }
    'export' {
        $ddl = docker exec $container pg_dump -U postgres -d postgres --schema-only --schema=public --schema=sf_p2 --no-owner --no-privileges --no-comments
        if ($LASTEXITCODE -ne 0) { throw 'The local schema-only dump failed.' }
        $header = '-- Provisional local Supabase schema. It is not the original SecureFlow deployment schema.'
        $safeDdl = $ddl | Where-Object { $_ -notmatch '^\\(un)?restrict ' }
        @($header) + $safeDdl | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'LOCAL_SCHEMA_EXPORT.sql') -Encoding utf8
    }
  }
} finally {
    foreach ($entry in $previousEnvironment.GetEnumerator()) {
        if ($null -eq $entry.Value) {
            Remove-Item -LiteralPath "Env:$($entry.Key)" -ErrorAction SilentlyContinue
        } else {
            [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value, 'Process')
        }
    }
}
