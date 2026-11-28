$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Core = Join-Path $Root "core"
$Tmp = Join-Path $env:TEMP ("zetrayan_core_" + [guid]::NewGuid().ToString("N"))

New-Item -ItemType Directory -Force -Path $Core, $Tmp | Out-Null

try {
    Write-Host "[1/3] Fetching latest Xray-core release metadata..."
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/XTLS/Xray-core/releases/latest" -Headers @{ "User-Agent" = "ZetrayanVPN" }
    $xrayAsset = $release.assets | Where-Object { $_.name -eq "Xray-windows-64.zip" } | Select-Object -First 1
    if (-not $xrayAsset) { throw "Xray-windows-64.zip not found in latest release" }

    $xrayZip = Join-Path $Tmp "xray.zip"
    Write-Host "[2/3] Downloading $($xrayAsset.name)..."
    Invoke-WebRequest -Uri $xrayAsset.browser_download_url -OutFile $xrayZip
    Expand-Archive -Path $xrayZip -DestinationPath (Join-Path $Tmp "xray") -Force

    Copy-Item (Join-Path $Tmp "xray\xray.exe") (Join-Path $Core "xray-client.exe") -Force
    Copy-Item (Join-Path $Tmp "xray\geoip.dat") (Join-Path $Core "geoip.dat") -Force
    Copy-Item (Join-Path $Tmp "xray\geosite.dat") (Join-Path $Core "geosite.dat") -Force

    Write-Host "[3/3] Downloading Wintun 0.14.1..."
    $wtZip = Join-Path $Tmp "wintun.zip"
    Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile $wtZip
    Expand-Archive -Path $wtZip -DestinationPath (Join-Path $Tmp "wintun") -Force
    Copy-Item (Join-Path $Tmp "wintun\wintun\bin\amd64\wintun.dll") (Join-Path $Core "wintun.dll") -Force

    Write-Host "Done! Core files placed into $Core"
} finally {
    Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue
}
