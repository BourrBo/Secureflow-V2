param([Parameter(Mandatory=$true)][string]$Library)
$ErrorActionPreference = 'Stop'
Add-Type -Path $Library
$api = [NuGet.Versioning.NuGetVersion]
$comparer = [NuGet.Versioning.VersionComparer]::VersionRelease
while ($null -ne ($line = [Console]::ReadLine())) {
  $pair = $line.Split([char]9)
  try {
    [Console]::WriteLine([Math]::Sign($comparer.Compare($api::Parse($pair[0]), $api::Parse($pair[1]))))
  } catch {
    [Console]::WriteLine('unsupported')
  }
}

