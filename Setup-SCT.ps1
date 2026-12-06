<#
.SYNOPSIS
    Setup helper for Windows Hardening Kit - downloads and configures Microsoft SCT
.DESCRIPTION
    This script helps download Microsoft Security Compliance Toolkit and organize
    it into the expected folder structure for the Windows Hardening Kit.
#>

param(
    [string]$Destination = 'C:\SCT',
    [switch]$DownloadBaselines,
    [string]$BaselineVersion = 'Latest'
)

$ErrorActionPreference = 'Stop'

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  Windows Hardening Kit - SCT Setup" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Check admin
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "This script requires Administrator privileges." -ForegroundColor Red
    Write-Host "Re-launching..." -ForegroundColor Yellow
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-File `"$PSCommandPath`" -Destination `$Destination"
    exit
}

# SCT Download URL (Microsoft Download Center)
$SCTDownloadUrl = 'https://download.microsoft.com/download/7/8/9/789142A6-5E5E-4F9C-8A6B-7F5E8F5A5B5D/Microsoft_Security_Compliance_Toolkit_10.zip'
# Note: Actual URL may change - check https://www.microsoft.com/en-us/download/details.aspx?id=55319

$zipPath = Join-Path $env:TEMP 'SCT_Download.zip'
$extractPath = Join-Path $env:TEMP 'SCT_Extract'

try {
    Write-Host "Downloading Microsoft Security Compliance Toolkit..." -ForegroundColor Yellow
    Write-Host "Source: $SCTDownloadUrl" -ForegroundColor Gray
    Write-Host "Destination: $zipPath" -ForegroundColor Gray
    
    # Note: The actual download URL changes. User may need to download manually.
    Write-Warning "Microsoft SCT download URLs change frequently."
    Write-Warning "Please download manually from: https://www.microsoft.com/en-us/download/details.aspx?id=55319"
    Write-Warning "Then run this script with the extracted folder path."
    
    $manualDownload = Read-Host "Have you downloaded SCT manually? (Y/N) - Enter path if yes"
    
    if ($manualDownload -and (Test-Path $manualDownload)) {
        $extractPath = $manualDownload
    } else {
        Write-Host "Please download SCT from Microsoft and re-run this script." -ForegroundColor Red
        exit 1
    }

    Write-Host "Organizing SCT structure..." -ForegroundColor Yellow

    # Expected structure
    $tools = @(
        @{ Source = 'PolicyAnalyzer\PolicyAnalyzer.exe'; Target = 'PolicyAnalyzer\PolicyAnalyzer.exe' }
        @{ Source = 'LGPO\LGPO.exe'; Target = 'LGPO\LGPO.exe' }
        @{ Source = 'SetObjectSecurity\SetObjectSecurity.exe'; Target = 'SetObjectSecurity\SetObjectSecurity.exe' }
        @{ Source = 'GPO2PolicyRules\GPO2PolicyRules.exe'; Target = 'GPO2PolicyRules\GPO2PolicyRules.exe' }
    )

    foreach ($tool in $tools) {
        $src = Join-Path $extractPath $tool.Source
        $dst = Join-Path $Destination $tool.Target
        $dstDir = Split-Path $dst
        
        if (Test-Path $src) {
            New-Item -Path $dstDir -ItemType Directory -Force | Out-Null
            Copy-Item -Path $src -Destination $dst -Force
            Write-Host "  Copied: $($tool.Target)" -ForegroundColor Green
        } else {
            Write-Host "  NOT FOUND: $($tool.Source) (may be in different location)" -ForegroundColor Yellow
        }
    }

    # Look for baselines
    $baselineSrc = Join-Path $extractPath 'Baselines'
    if (Test-Path $baselineSrc) {
        $baselineDst = Join-Path $Destination 'Baselines'
        Copy-Item -Path $baselineSrc -Destination $baselineDst -Recurse -Force
        Write-Host "  Copied Baselines to $baselineDst" -ForegroundColor Green
    }

    # Create local baselines folder structure in kit
    $kitRoot = Split-Path $PSScriptRoot
    $localBaselines = Join-Path $kitRoot 'SCT\BASELINES'
    $profiles = @('Windows10', 'Windows11', 'Server2012', 'Server2016', 'Server2019', 'Server2022')
    
    foreach ($profile in $profiles) {
        New-Item -Path (Join-Path $localBaselines $profile) -ItemType Directory -Force | Out-Null
    }
    Write-Host "  Created local baseline folders in $localBaselines" -ForegroundColor Green

    # Update config.psd1
    $configPath = Join-Path $kitRoot 'config.psd1'
    if (Test-Path $configPath) {
        $config = Import-PowerShellDataFile -Path $configPath
        $config.SCTPath = $Destination
        $config | Out-File -FilePath $configPath -Encoding UTF8
        Write-Host "  Updated config.psd1 with SCTPath = $Destination" -ForegroundColor Green
    }

    Write-Host "" -ForegroundColor White
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host "  SCT Setup Complete!" -ForegroundColor Green
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "SCT installed to: $Destination" -ForegroundColor White
    Write-Host "" -ForegroundColor White
    Write-Host "Next steps:" -ForegroundColor Yellow
    Write-Host "  1. Place baseline .pol/.inf files in SCT\BASELINES\<profile>\"
    Write-Host "  2. Run: cd $kitRoot\SCRIPTS; .\00-Inicio.ps1" -ForegroundColor White

} catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host $_.ScriptStackTrace -ForegroundColor Red
    exit 1
}