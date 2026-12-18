param(
    [Parameter(Mandatory)] [string] $WorkDir,
    [Parameter(Mandatory)] [string] $SupabaseCli,
    [Parameter(Mandatory)] [ValidateSet('base', 'upgrade', 'rollback', 'remediate', 'rollback-remediation', 'second-remediation', 'rollback-second-remediation', 'check')] [string] $Mode
)

$ErrorActionPreference = 'Stop'
$p2 = Split-Path -Parent $PSScriptRoot
$container = 'supabase_db_secureflow-p2-closure'
$status = & $SupabaseCli --workdir $WorkDir status -o json 2>$null | ConvertFrom-Json
if ($LASTEXITCODE -or -not (([uri]$status.DB_URL).IsLoopback) -or
    ([uri]$status.DB_URL).Port -ne 54422 -or -not (([uri]$status.API_URL).IsLoopback) -or
    ([uri]$status.API_URL).Port -ne 54421) {
    throw 'Expected the disposable closure Supabase stack.'
}
if ((docker port $container 5432/tcp) -notmatch ':54422$') {
    throw 'Unexpected Docker database binding.'
}

$phase0 = Join-Path $p2 'Phase-0 (Ground Truth and Safety Net)/local'
$phase1 = Join-Path $p2 'Phase-1 (Supply Chain Evidence Foundation)'
$phase2 = Join-Path $p2 'Phase-2 (Asset Identity and Graph Storage)'
$files = switch ($Mode) {
    'base' {
        Join-Path $phase0 'provisional_core.sql'
        Join-Path $phase0 'provisional_auxiliary.sql'
        Join-Path $phase1 'migrations/001_supply_chain.sql'
        Join-Path $phase2 'migrations/001_graph.sql'
    }
    'upgrade' {
        Join-Path $phase1 'migrations/002_openvex_import.sql'
        Join-Path $phase2 'migrations/002_live_scope.sql'
    }
    'rollback' {
        Join-Path $phase2 'rollback/002_live_scope.down.sql'
        Join-Path $phase1 'rollback/002_openvex_import.down.sql'
    }
    'remediate' {
        Join-Path $phase1 'migrations/003_evidence_lifecycle.sql'
        Join-Path $phase1 'migrations/004_vex_publication.sql'
        Join-Path $phase1 'migrations/005_scan_coverage.sql'
        Join-Path $phase2 'migrations/003_application_root.sql'
    }
    'rollback-remediation' {
        Join-Path $phase2 'rollback/003_application_root.down.sql'
        Join-Path $phase1 'rollback/005_scan_coverage.down.sql'
        Join-Path $phase1 'rollback/004_vex_publication.down.sql'
        Join-Path $phase1 'rollback/003_evidence_lifecycle.down.sql'
    }
    'second-remediation' {
        Join-Path $phase1 'migrations/006_native_evidence_permissions.sql'
        Join-Path $phase1 'migrations/007_publisher_lifecycle.sql'
    }
    'rollback-second-remediation' {
        Join-Path $phase1 'rollback/007_publisher_lifecycle.down.sql'
    }
    'check' { Join-Path $PSScriptRoot 'fixtures/rls_scope.sql' }
}
foreach ($file in $files) {
    Get-Content -LiteralPath $file -Raw |
        docker exec -i $container psql -X -q -v ON_ERROR_STOP=1 -U postgres -d postgres
    if ($LASTEXITCODE) { throw "Closure schema failed for $(Split-Path -Leaf $file)." }
    Write-Output "Passed $(Split-Path -Leaf $file)"
}
