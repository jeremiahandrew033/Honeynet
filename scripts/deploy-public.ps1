<#
.SYNOPSIS
    Builds, verifies, and deploys the isolated Honeynet public website to Cloudflare Workers Static Assets.
.DESCRIPTION
    Executes frontend public build (vite --mode public-site) and bundle isolation checks,
    scans dist-public for source maps, local paths, private IPs, and secret patterns,
    applies production security headers (_headers), and deploys static assets only via Wrangler.
#>

[CmdletBinding()]
param(
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$env:WRANGLER_HIDE_BANNER = 'true'

$RepoRoot = Split-Path -Parent $PSScriptRoot
$FrontendDir = Join-Path $RepoRoot 'frontend'
$DistPublicDir = Join-Path $FrontendDir 'dist-public'
$HeadersSource = Join-Path $FrontendDir 'cloudflare-public.headers'
$WranglerConfig = Join-Path $FrontendDir 'wrangler.jsonc'

function Assert-Command {
    param([string]$Name)
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "Required command '$Name' was not found in PATH."
    }
}

Write-Host '==> Validating toolchain...' -ForegroundColor Cyan
Assert-Command 'node'
Assert-Command 'npm.cmd'
Assert-Command 'npx.cmd'

if (-not (Test-Path $WranglerConfig)) {
    throw "Missing Wrangler config: $WranglerConfig"
}
if (-not (Test-Path $HeadersSource)) {
    throw "Missing security headers file: $HeadersSource"
}

Push-Location $FrontendDir
try {
    Write-Host '==> Checking Wrangler availability and authentication...' -ForegroundColor Cyan
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $wranglerVersion = (& npx.cmd --yes wrangler --version 2>&1 | Out-String).Trim()
    $wranglerExit = $LASTEXITCODE
    $ErrorActionPreference = $prevPref
    if ($wranglerExit -ne 0) {
        throw "Wrangler check failed: $wranglerVersion"
    }
    Write-Host "Wrangler: $wranglerVersion"

    $ErrorActionPreference = 'Continue'
    $whoamiOutput = (& npx.cmd wrangler whoami 2>&1 | Out-String).Trim()
    $whoamiExit = $LASTEXITCODE
    $ErrorActionPreference = $prevPref
    if ($whoamiExit -ne 0) {
        Write-Error "Wrangler is not authenticated. Run 'npx.cmd wrangler login' in '$FrontendDir' and retry."
        exit 1
    }

    Write-Host '==> Running public frontend build and bundle isolation verification...' -ForegroundColor Cyan
    $ErrorActionPreference = 'Continue'
    & npm.cmd run build:public
    $buildExit = $LASTEXITCODE
    $ErrorActionPreference = $prevPref
    if ($buildExit -ne 0) {
        throw 'npm.cmd run build:public failed.'
    }

    if (-not (Test-Path $DistPublicDir)) {
        throw "Expected build directory missing: $DistPublicDir"
    }

    Write-Host '==> Scanning dist-public for disallowed files and sensitive patterns...' -ForegroundColor Cyan
    $disallowedFiles = Get-ChildItem -Path $DistPublicDir -Recurse -File | Where-Object {
        $_.Extension -eq '.map' -or
        $_.Name -like '.env*' -or
        $_.Name -eq 'workspace.html' -or
        $_.Name -match '\.(db|sqlite|sqlite3|pem|key|crt|log)$'
    }
    if ($disallowedFiles) {
        $paths = ($disallowedFiles | ForEach-Object { $_.FullName }) -join ', '
        throw "Disallowed files found in dist-public: $paths"
    }

    $secretPattern = '(100\.98\.137\.79|D:\\honeynet|D:/honeynet|workspace\.html|sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{20,}|-----BEGIN)'
    $leaks = Get-ChildItem -Path $DistPublicDir -Recurse -File | Select-String -Pattern $secretPattern
    if ($leaks) {
        throw "Sensitive or private-only reference detected in dist-public: $($leaks[0].Path):$($leaks[0].LineNumber)"
    }

    Write-Host '==> Staging Cloudflare static _headers...' -ForegroundColor Cyan
    Copy-Item -Path $HeadersSource -Destination (Join-Path $DistPublicDir '_headers') -Force

    if ($DryRun) {
        Write-Host '==> DryRun enabled; running wrangler deploy --dry-run...' -ForegroundColor Yellow
        $ErrorActionPreference = 'Continue'
        & npx.cmd wrangler deploy --config $WranglerConfig --dry-run
        $dryExit = $LASTEXITCODE
        $ErrorActionPreference = $prevPref
        if ($dryExit -ne 0) {
            throw 'Wrangler dry-run failed.'
        }
        exit 0
    }

    Write-Host '==> Deploying static assets to Cloudflare Workers...' -ForegroundColor Cyan
    $ErrorActionPreference = 'Continue'
    $deployLines = & npx.cmd wrangler deploy --config $WranglerConfig 2>&1 | ForEach-Object { "$_" }
    $deployExit = $LASTEXITCODE
    $ErrorActionPreference = $prevPref
    $deployLines | ForEach-Object { Write-Host $_ }
    if ($deployExit -ne 0) {
        throw "Wrangler deploy failed with exit code $deployExit."
    }

    $urlMatch = $deployLines | Select-String -Pattern 'https://[a-zA-Z0-9.-]+\.workers\.dev' | Select-Object -First 1
    if ($urlMatch) {
        Write-Host "`nLive Public HTTPS URL: $($urlMatch.Matches[0].Value)" -ForegroundColor Green
    } else {
        Write-Host "`nDeployment succeeded. Check Wrangler output above for the assigned workers.dev URL." -ForegroundColor Green
    }
}
finally {
    Pop-Location
}
