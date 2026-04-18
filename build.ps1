$ErrorActionPreference = 'Stop'

$sources = @(
    'main.c',
    'util.c',
    'auth.c',
    'crypto.c',
    'stego.c'
)

gcc -Wall -Wextra -std=c11 -O2 @sources -ladvapi32 -o stegapp.exe

if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

$webSources = @(
    'webcli.c',
    'util.c',
    'auth.c',
    'crypto.c',
    'stego.c'
)

gcc -Wall -Wextra -std=c11 -O2 @webSources -ladvapi32 -o webcli.exe

if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

Write-Host "Built stegapp.exe and webcli.exe"
