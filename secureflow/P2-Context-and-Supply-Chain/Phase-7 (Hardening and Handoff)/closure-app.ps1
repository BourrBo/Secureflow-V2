param(
    [Parameter(Mandatory)] [string] $WorkDir,
    [Parameter(Mandatory)] [string] $SupabaseCli,
    [Parameter(Mandatory)] [string] $Python,
    [Parameter(Mandatory)] [ValidateSet('backend', 'frontend', 'test', 'build', 'browser', 'load')] [string] $Mode,
    [string] $EvidenceDirectory = $WorkDir
)

$ErrorActionPreference = 'Stop'
$p2 = Split-Path -Parent $PSScriptRoot
$frontend = Split-Path -Parent $p2
$backend = Join-Path (Split-Path -Parent $frontend) 'backend'
$status = & $SupabaseCli --workdir $WorkDir status -o json 2>$null | ConvertFrom-Json
if ($LASTEXITCODE -or -not (([uri]$status.DB_URL).IsLoopback) -or
    ([uri]$status.DB_URL).Port -ne 54422 -or -not (([uri]$status.API_URL).IsLoopback) -or
    ([uri]$status.API_URL).Port -ne 54421) {
    throw 'Expected loopback Auth and PostgreSQL for the closure stack.'
}

$variables = @{
    DATABASE_URL = $status.DB_URL
    INTEGRATIONS_DATABASE_URL = $status.DB_URL
    SUPABASE_URL = $status.API_URL
    SUPABASE_ANON_KEY = $status.ANON_KEY
    PYTHON_DOTENV_DISABLED = '1'
    PYTHONDONTWRITEBYTECODE = '1'
    APP_ENV = 'development'
    ZAP_AUTOSTART = 'false'
    P2_CONTEXT_ENABLED = 'true'
    P2_VEX_IMPORT_ENABLED = 'true'
    P2_VEX_PUBLISHER_NAME = 'SecureFlow fixture'
    P2_VEX_PUBLISHER_NAMESPACE = 'https://secureflow-test.example/csaf'
    CORS_EXTRA_ORIGINS = 'http://127.0.0.1:5184'
    VITE_SUPABASE_URL = $status.API_URL
    VITE_SUPABASE_ANON_KEY = $status.ANON_KEY
    VITE_API_URL = 'http://127.0.0.1:8014'
    VITE_P2_CONTEXT_ENABLED = 'true'
    P2_CLOSURE_SCHEMA = 'true'
    P2_TEST_DB_CONTAINER = 'supabase_db_secureflow-p2-closure'
}
if ($Mode -in 'test', 'load') {
    $variables.P2_LOCAL_SUPABASE_SERVICE_ROLE = $status.SERVICE_ROLE_KEY
}
if ($Mode -eq 'load') {
    $backendListener = Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 8014 -State Listen
    $variables.P2_CLOSURE_API_PID = [string]$backendListener.OwningProcess
}
if ($Mode -eq 'browser') {
    $variables.P2_UI_SERVICE_ROLE = $status.SERVICE_ROLE_KEY
    $variables.P2_UI_STACK = 'closure'
}
$old = @{}
foreach ($entry in $variables.GetEnumerator()) {
    $old[$entry.Key] = [Environment]::GetEnvironmentVariable($entry.Key, 'Process')
    [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value, 'Process')
}
try {
    Push-Location $(if ($Mode -in 'backend', 'test', 'load') { $backend } else { $frontend })
    try {
        switch ($Mode) {
            'backend' { & $Python -m uvicorn main:app --host 127.0.0.1 --port 8014 --no-access-log }
            'frontend' { npm.cmd run dev -- --host 127.0.0.1 --port 5184 --strictPort }
            'test' { & $Python -m pytest -q -s --tb=line --assert=plain tests $p2 }
            'build' {
                npm.cmd run typecheck
                if ($LASTEXITCODE) { exit $LASTEXITCODE }
                npm.cmd run build
            }
            'browser' {
                $files = @('MIGRATED_GRAPH_DEMO.png', 'MIGRATED_POTENTIAL_LEAD.png') |
                    ForEach-Object { Join-Path $EvidenceDirectory $_ }
                node.exe (Join-Path $PSScriptRoot 'smoke_graph.mjs') @files
            }
            'load' { & $Python (Join-Path $PSScriptRoot 'bench_graph.py') (Join-Path $EvidenceDirectory 'closure-load.json') }
        }
        if ($LASTEXITCODE) { exit $LASTEXITCODE }
    } finally {
        Pop-Location
    }
} finally {
    foreach ($key in $old.Keys) {
        [Environment]::SetEnvironmentVariable($key, $old[$key], 'Process')
    }
}
