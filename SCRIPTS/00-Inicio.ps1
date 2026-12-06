#requires -Version 5.1
<#
.SYNOPSIS
    Windows Hardening Kit - Main Entry Point and Interactive Menu
.DESCRIPTION
    Identifies the system, validates SCT configuration, and presents the main menu
    for all hardening operations.
#>

$script:ModuleRoot = Split-Path $PSScriptRoot
Import-Module (Join-Path $script:ModuleRoot 'common.psm1') -Force

function Show-Banner {
    Clear-Host
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host "     WINDOWS HARDENING MANAGER" -ForegroundColor Yellow
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host ""
}

function Show-SystemInfo {
    $os = Get-OSProfile
    $config = Get-Config

    Write-Host "System Information:" -ForegroundColor Green
    Write-Host "  OS:           $($os.Caption) (Build $($os.BuildNumber))" -ForegroundColor White
    Write-Host "  Profile:      $($os.ProfileName)" -ForegroundColor White
    Write-Host "  Domain Joined: $($os.IsDomainJoined)" -ForegroundColor White
    Write-Host "  Admin Rights:  $(if (Test-Admin) { 'Yes' } else { 'No (elevation required)' })" -ForegroundColor White
    Write-Host ""

    $sctPath = $config.SCTPath
    if (-not $sctPath) { $sctPath = $env:SCT_PATH }
    if (-not $sctPath) { $sctPath = 'NOT CONFIGURED' }
    Write-Host "SCT Path:       $sctPath" -ForegroundColor White
    Write-Host ""
}

function Show-Menu {
    Write-Host "  1. Identificar equipo" -ForegroundColor Yellow
    Write-Host "  2. Backup local de configuracion" -ForegroundColor Yellow
    Write-Host "  3. Auditoria de seguridad" -ForegroundColor Yellow
    Write-Host "  4. Analizar riesgos con SCT" -ForegroundColor Yellow
    Write-Host "  5. Comparar Security Baselines" -ForegroundColor Yellow
    Write-Host "  6. Aplicar Hardening" -ForegroundColor Yellow
    Write-Host "  7. Verificar configuracion" -ForegroundColor Yellow
    Write-Host "  8. Generar informes" -ForegroundColor Yellow
    Write-Host "  9. Consultar historial" -ForegroundColor Yellow
    Write-Host " 10. Restaurar backup local" -ForegroundColor Yellow
    Write-Host "  0. Salir" -ForegroundColor Red
    Write-Host ""
    Write-Host "========================================" -ForegroundColor Cyan
}

function Invoke-Script {
    param([Parameter(Mandatory)][string]$ScriptName)
    $scriptPath = Join-Path $PSScriptRoot "$ScriptName.ps1"
    if (-not (Test-Path $scriptPath)) {
        Write-Log -Level Error -Module 'Menu' -Message "Script not found: $scriptPath"
        Write-Host "ERROR: Script not found: $ScriptName.ps1" -ForegroundColor Red
        return
    }
    Write-Log -Level Info -Module 'Menu' -Message "Launching $ScriptName"
    & $scriptPath
}

function Show-History {
    $historyFile = Join-Path (Get-OutputPath 'INFORMES') 'history.json'
    if (-not (Test-Path $historyFile)) {
        Write-Host "No history found." -ForegroundColor Yellow
        Read-Host "Press Enter to continue"
        return
    }
    $history = Get-Content $historyFile -Raw | ConvertFrom-Json
    if (-not $history -or $history.Count -eq 0) {
        Write-Host "History is empty." -ForegroundColor Yellow
        Read-Host "Press Enter to continue"
        return
    }
    Clear-Host
    Write-Host "Execution History:" -ForegroundColor Cyan
    Write-Host ""
    $history | Sort-Object { [datetime]$_.timestamp } -Descending | Select-Object -First 20 | ForEach-Object {
        Write-Host "  $($_.timestamp)  $($_.profile)  $($_.action)  $($_.status)" -ForegroundColor White
    }
    Write-Host ""
    Read-Host "Press Enter to continue"
}

function Configure-SCTPath {
    Write-Host "Current SCT Path: $($config.SCTPath)" -ForegroundColor White
    Write-Host "Enter new path (or leave blank to keep current):" -ForegroundColor Yellow
    $newPath = Read-Host "SCT Path"
    if ($newPath -and (Test-Path $newPath)) {
        Set-Config -Key 'SCTPath' -Value $newPath
        Write-Host "SCT Path updated successfully." -ForegroundColor Green
    } elseif ($newPath) {
        Write-Host "Path does not exist." -ForegroundColor Red
    }
    Read-Host "Press Enter to continue"
}

# Main execution
try {
    # Check for admin rights early
    if (-not (Test-Admin)) {
        $config = Get-Config
        if ($config.AutoElevate) {
            Write-Host "Administrator privileges required. Re-launching..." -ForegroundColor Yellow
            Invoke-Elevated -Command $PSCommandPath
            exit
        } else {
            Write-Host "WARNING: Not running as Administrator. Some operations will fail." -ForegroundColor Red
            Write-Host ""
        }
    }

    # Initialize config if first run
    $config = Get-Config
    if (-not $config.SCTPath -and -not $env:SCT_PATH) {
        Show-Banner
        Write-Host "FIRST RUN: SCT Path not configured." -ForegroundColor Yellow
        Write-Host "Download Microsoft Security Compliance Toolkit from:" -ForegroundColor White
        Write-Host "  https://www.microsoft.com/en-us/download/details.aspx?id=55319" -ForegroundColor Cyan
        Write-Host ""
        Write-Host "Extract it and enter the root folder path (containing PolicyAnalyzer, LGPO, etc.):" -ForegroundColor Yellow
        $sctPath = Read-Host "SCT Root Path"
        if ($sctPath -and (Test-Path $sctPath)) {
            Set-Config -Key 'SCTPath' -Value $sctPath
            Write-Host "SCT Path saved." -ForegroundColor Green
        } else {
            Write-Host "Invalid path. You can configure it later from the menu." -ForegroundColor Red
        }
        Read-Host "Press Enter to continue"
    }

    # Main menu loop
    :menuLoop while ($true) {
        Show-Banner
        Show-SystemInfo

        $os = Get-OSProfile
        if ($os.ProfileName -like 'Server2012*') {
            Write-Host "WARNING: Windows Server 2012/2012R2 detected." -ForegroundColor Red
            Write-Host "  No official Microsoft baseline exists for this version." -ForegroundColor Yellow
            Write-Host "  Only audit/compatibility mode is available." -ForegroundColor Yellow
            Write-Host ""
        }
        if ($os.IsDomainJoined -and $config.DomainPrecedence) {
            Write-Host "NOTICE: This machine is domain-joined." -ForegroundColor Yellow
            Write-Host "  Domain GPOs may override local policies applied via LGPO." -ForegroundColor Yellow
            Write-Host ""
        }

        Show-Menu
        $choice = Read-Host "Seleccione una opcion"

        switch ($choice) {
            '1' {
                Show-Banner
                Write-Host "System Identification Complete" -ForegroundColor Green
                Write-Host "Profile: $($os.ProfileName)" -ForegroundColor White
                Write-Host "Domain Joined: $($os.IsDomainJoined)" -ForegroundColor White
                Write-Host "Admin Rights: $(if (Test-Admin) { 'Yes' } else { 'No' })" -ForegroundColor White
                Read-Host "Press Enter to continue"
            }
            '2' { Invoke-Script '01-Backup-Local' }
            '3' { Invoke-Script '03-Auditoria' }
            '4' { Invoke-Script '04-Analisis' }
            '5' {
                $baselines = Get-AvailableBaselines
                if ($baselines.Count -eq 0) {
                    Write-Host "No baselines found. Populate SCT\BASELINES\ or configure SCT path." -ForegroundColor Red
                } else {
                    Write-Host "Available Baselines:" -ForegroundColor Green
                    $baselines | ForEach-Object { Write-Host "  $($_.Name) ($($_.Source)) - $($_.Path)" }
                }
                Read-Host "Press Enter to continue"
            }
            '6' { Invoke-Script '05-Hardening' }
            '7' { Invoke-Script '06-Verificacion' }
            '8' { Invoke-Script '07-Informe' }
            '9' { Show-History }
            '10' { Invoke-Script '08-Restaurar' }
            '0' {
                Write-Host "Exiting..." -ForegroundColor Cyan
                break menuLoop
            }
            'sct' { Configure-SCTPath }
            default {
                Write-Host "Invalid option. Press Enter to continue." -ForegroundColor Red
                Read-Host
            }
        }
    }
} catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    Write-Log -Level Error -Module 'Menu' -Message $_.Exception.Message -Exception $_.Exception
    Read-Host "Press Enter to exit"
}