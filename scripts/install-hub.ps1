<#
.SYNOPSIS
    YunqiSentinel Federation Hub — One-Command Self-Hosted Bootstrapper (Windows PowerShell).

.DESCRIPTION
    Verifies Java 21+, prepares the .\yunqisentinel-hub directory and data directory,
    locates a local dist\YunqiSentinel-Hub-*.jar (or downloads the latest GitHub Release),
    runs --init to create hub.properties, encrypted Ed25519 Hub keypair, SQLite WAL database,
    and bootstrap credentials, then prints the WebUI URL, credentials path, and exact /ys join command.

.EXAMPLE
    .\scripts\install-hub.ps1
.EXAMPLE
    .\scripts\install-hub.ps1 -InstallDir "C:\SentinelHub" -Port 18080 -PublicUrl "https://hub.example.com"
#>
[CmdletBinding()]
param(
    [string]$InstallDir = ".\yunqisentinel-hub",
    [string]$HostAddress = "0.0.0.0",
    [ValidateRange(1, 65535)]
    [int]$Port = 18080,
    [string]$HubName = "YunqiSentinel Federation Hub",
    [string]$PublicUrl = "",
    [string]$JarPath = "",
    [string]$Version = "latest",
    [string]$Repo = "abc123669/YunqiSentinel",
    [string]$JavaOpts = "-Xms64m -Xmx256m",
    [switch]$NoIpRefresh
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Step {
    param([string]$Message)
    Write-Host "[YunqiSentinel] $Message" -ForegroundColor Green
}

function Write-Fail {
    param([string]$Message)
    Write-Host "[YunqiSentinel] ERROR: $Message" -ForegroundColor Red
}

if ([string]::IsNullOrWhiteSpace($PublicUrl)) {
    $PublicUrl = "http://localhost:$Port"
}

# ------------------------------------------------------------------------------
# 1. Verify Java 21+
# ------------------------------------------------------------------------------
$javaCmd = Get-Command java -ErrorAction SilentlyContinue
if (-not $javaCmd) {
    Write-Fail "Java 21+ is required, but 'java' was not found in PATH."
    Write-Host "Install Eclipse Temurin 21 JRE: https://adoptium.net/temurin/releases/?version=21"
    exit 1
}

$prevErrorAction = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$versionOutput = (& java -version 2>&1)
$ErrorActionPreference = $prevErrorAction

$firstLine = ($versionOutput | Select-Object -First 1) -as [string]
if ($firstLine -match 'version "(\d+)') {
    $javaMajor = [int]$Matches[1]
} else {
    $javaMajor = 0
}

if ($javaMajor -lt 21) {
    Write-Fail "Java 21+ is required (detected: $firstLine)."
    Write-Host "Install Eclipse Temurin 21 JRE: https://adoptium.net/temurin/releases/?version=21"
    exit 1
}
Write-Step "Verified Java runtime: $firstLine"

# ------------------------------------------------------------------------------
# 2. Prepare installation & data directories
# ------------------------------------------------------------------------------
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
$absInstallDir = (Resolve-Path -Path $InstallDir).Path
$dataDir = Join-Path $absInstallDir "data"
New-Item -ItemType Directory -Path $dataDir -Force | Out-Null

$targetJar = Join-Path $absInstallDir "YunqiSentinel-Hub.jar"

# ------------------------------------------------------------------------------
# 3. Acquire Hub JAR (explicit -> local dist/ -> local build/ -> existing -> GitHub Release)
# ------------------------------------------------------------------------------
function Find-LocalHubJar {
    $scriptDir = Split-Path -Parent $PSCommandPath
    $repoRoot = Split-Path -Parent $scriptDir
    $searchDirs = @(
        (Join-Path (Get-Location).Path "dist"),
        (Join-Path $repoRoot "dist"),
        (Join-Path (Get-Location).Path "sentinel-hub\build\libs"),
        (Join-Path $repoRoot "sentinel-hub\build\libs")
    )

    foreach ($dir in $searchDirs) {
        if (Test-Path -Path $dir -PathType Container) {
            $match = Get-ChildItem -Path $dir -Filter "YunqiSentinel-Hub-*.jar" -File |
                Sort-Object LastWriteTime -Descending |
                Select-Object -First 1
            if ($match) {
                return $match.FullName
            }
        }
    }
    return $null
}

function Get-ReleaseHubJar {
    param([string]$Destination)

    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $apiUrl = if ($Version -eq "latest") {
        "https://api.github.com/repos/$Repo/releases/latest"
    } else {
        "https://api.github.com/repos/$Repo/releases/tags/$Version"
    }

    Write-Step "Querying GitHub Releases ($Repo @ $Version)..."
    $headers = @{
        "Accept"     = "application/vnd.github+json"
        "User-Agent" = "YunqiSentinel-Bootstrapper"
    }
    $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers -Method Get
    $asset = $release.assets | Where-Object { $_.name -like "YunqiSentinel-Hub-*.jar" } | Select-Object -First 1
    if (-not $asset) {
        throw "Could not locate YunqiSentinel-Hub-*.jar in release '$($release.tag_name)'. Build locally with '.\gradlew.bat packageRelease' or pass -JarPath."
    }

    $tmpPath = "$Destination.download"
    Write-Step "Downloading $($asset.browser_download_url) ..."
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $tmpPath -UseBasicParsing
    Move-Item -Path $tmpPath -Destination $Destination -Force
    Write-Step "Downloaded Hub JAR to $Destination"
}

if (-not [string]::IsNullOrWhiteSpace($JarPath)) {
    if (-not (Test-Path -Path $JarPath -PathType Leaf)) {
        Write-Fail "Specified JAR does not exist: $JarPath"
        exit 1
    }
    Copy-Item -Path $JarPath -Destination $targetJar -Force
    Write-Step "Copied explicit Hub JAR from $JarPath"
} else {
    $localJar = Find-LocalHubJar
    if ($localJar) {
        Copy-Item -Path $localJar -Destination $targetJar -Force
        Write-Step "Using local build artifact: $localJar"
    } elseif (Test-Path -Path $targetJar -PathType Leaf) {
        Write-Step "Using existing Hub JAR at $targetJar"
    } else {
        Get-ReleaseHubJar -Destination $targetJar
    }
}

# ------------------------------------------------------------------------------
# 4. Run --init to bootstrap hub.properties, Ed25519 keypair, SQLite DB & tokens
# ------------------------------------------------------------------------------
$jvmArgList = @()
if (-not [string]::IsNullOrWhiteSpace($JavaOpts)) {
    $jvmArgList = $JavaOpts -split '\s+' | Where-Object { $_ -ne '' }
}

$initArgs = @()
$initArgs += $jvmArgList
$initArgs += @(
    "-jar", $targetJar,
    "--init",
    "--data-dir", $dataDir,
    "--host", $HostAddress,
    "--port", "$Port",
    "--hub-name", $HubName,
    "--public-url", $PublicUrl
)
if ($NoIpRefresh) {
    $initArgs += "--no-ip-refresh"
}

Write-Step "Initializing YunqiSentinel Federation Hub in $dataDir ..."
& java @initArgs
if ($LASTEXITCODE -ne 0) {
    Write-Fail "Hub initialization exited with code $LASTEXITCODE."
    exit $LASTEXITCODE
}

# Sync chosen host/port/hubName/publicUrl into hub.properties
$propsFile = Join-Path $dataDir "hub.properties"
if (Test-Path -Path $propsFile -PathType Leaf) {
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.AddRange([string[]](Get-Content -Path $propsFile -Encoding UTF8))

    $updates = [ordered]@{
        "host"      = $HostAddress
        "port"      = "$Port"
        "hubName"   = $HubName
        "publicUrl" = $PublicUrl
    }
    if ($NoIpRefresh) {
        $updates["autoRefreshIpFeeds"] = "false"
    }

    foreach ($key in $updates.Keys) {
        $escapedVal = ($updates[$key] -replace '\\', '\\' -replace ':', '\:' -replace '=', '\=')
        $found = $false
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -match "^$([regex]::Escape($key))=") {
                $lines[$i] = "$key=$escapedVal"
                $found = $true
                break
            }
        }
        if (-not $found) {
            $lines.Add("$key=$escapedVal")
        }
    }
    Set-Content -Path $propsFile -Value $lines -Encoding UTF8
}

# ------------------------------------------------------------------------------
# 5. Generate convenience launcher script (start-hub.ps1)
# ------------------------------------------------------------------------------
$startScript = Join-Path $absInstallDir "start-hub.ps1"
$startContent = @"
param(
    [Parameter(ValueFromRemainingArguments = `$true)]
    [string[]]`$ExtraArgs
)
Set-Location -Path "$absInstallDir"
`$opts = if (`$env:JAVA_OPTS) { `$env:JAVA_OPTS } else { "$JavaOpts" }
`$jvmArgs = `$opts -split '\s+' | Where-Object { `$_ -ne '' }
`$allArgs = @() + `$jvmArgs + @("-jar", "$targetJar", "--data-dir", "$dataDir", "--host", "$HostAddress", "--port", "$Port")
if (`$ExtraArgs) { `$allArgs += `$ExtraArgs }
& java @allArgs
"@
Set-Content -Path $startScript -Value $startContent -Encoding UTF8

# ------------------------------------------------------------------------------
# 6. Extract bootstrap summary (WebUI URL, credentials path, exact /ys join command)
# ------------------------------------------------------------------------------
$credsFile = Join-Path $dataDir "bootstrap-credentials.txt"
$joinCommand = ""
if (Test-Path -Path $credsFile -PathType Leaf) {
    $cmdLine = Select-String -Path $credsFile -Pattern '^\s*Command\s*:\s*(.+)$' | Select-Object -First 1
    if ($cmdLine) {
        $joinCommand = $cmdLine.Matches[0].Groups[1].Value.Trim()
    }
}

Write-Host ""
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  YunqiSentinel Federation Hub — Bootstrap Complete" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  Install Dir   : $absInstallDir"
Write-Host "  Data Dir      : $dataDir"
Write-Host "  WebUI URL     : http://localhost:$Port/  (Public: $PublicUrl/)"
Write-Host "  Credentials   : $credsFile"
if (-not [string]::IsNullOrWhiteSpace($joinCommand)) {
    Write-Host "  Join Command  : $joinCommand" -ForegroundColor Yellow
} else {
    Write-Host "  Join Command  : (Hub already initialized; mint invites in WebUI -> Nodes)"
}
Write-Host ""
Write-Host "  Start the Hub now:"
Write-Host "    $startScript" -ForegroundColor Green
Write-Host "======================================================================" -ForegroundColor Cyan
