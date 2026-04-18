$ErrorActionPreference = 'Stop'

& .\build.ps1

if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

Write-Host "Starting localhost app at http://localhost:8080"
node --openssl-legacy-provider .\server.js
