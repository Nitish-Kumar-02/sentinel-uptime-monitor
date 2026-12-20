$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (!(Test-Path .env)) {
  $bytes = New-Object byte[] 24
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  $rng.GetBytes($bytes)
  $rng.Dispose()
  $password = -join ($bytes | ForEach-Object { $_.ToString('x2') })
  Set-Content -Encoding ascii .env "POSTGRES_PASSWORD=$password"
}
docker compose up --build -d
if ($LASTEXITCODE -ne 0) { throw 'Docker startup failed' }
Write-Host 'Open http://localhost:8000 after startup. Logs: docker compose logs -f app'
