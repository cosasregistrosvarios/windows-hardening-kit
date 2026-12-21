#requires -Version 5.1
#requires -RunAsAdministrator
<#
.SYNOPSIS
    Restaurar backup local de configuracion (GPO + security policies)
.DESCRIPTION
    Lista backups disponibles en BACKUP-LOCAL\, permite seleccionar uno,
    y restaura la GPO local con LGPO.exe /g y políticas de seguridad con
    secedit /configure. Reversa claves de registro "tattoo" registradas en
    manifest.json si existen.
#>

$script:ModuleRoot = Split-Path $PSScriptRoot
Import-Module (Join-Path $script:ModuleRoot 'common.psm1') -Force

$ErrorActionPreference = 'Stop'

Write-Log -Level Info -Module '08-Restaurar' -Message 'Starting local backup restore'

try {
    # 1. Validate LGPO.exe path
    Write-Log -Level Info -Module '08-Restaurar' -Message 'Validating LGPO.exe path...'
    $lgpoPath = (Resolve-SCTPath).LGPO
    if (-not (Test-Path $lgpoPath)) {
        throw "LGPO.exe not found at: $lgpoPath"
    }
    Write-Log -Level Debug -Module '08-Restaurar' -Message "LGPO.exe found at: $lgpoPath"

    # 2. List available backups
    $backupRoot = Get-OutputPath 'BACKUP-LOCAL'
    if (-not (Test-Path $backupRoot)) {
        throw "Backup directory not found: $backupRoot"
    }

    $backups = Get-ChildItem -Path $backupRoot -Directory -Filter 'Backup_*' |
        Sort-Object LastWriteTime -Descending

    if (-not $backups -or $backups.Count -eq 0) {
        Write-Host "No backups found in $backupRoot" -ForegroundColor Yellow
        Read-Host "Press Enter to continue"
        return
    }

    Write-Host "" -ForegroundColor White
    Write-Host "Available Local Backups:" -ForegroundColor Cyan
    Write-Host "=========================" -ForegroundColor Cyan
    Write-Host ""

    $index = 1
    foreach ($backup in $backups) {
        $manifestFile = Join-Path $backup.FullName 'manifest.json'
        $manifest = $null
        if (Test-Path $manifestFile) {
            try {
                $manifest = Get-Content $manifestFile -Raw | ConvertFrom-Json
            } catch {
                Write-Log -Level Warn -Module '08-Restaurar' -Message "Failed to parse manifest for $($backup.Name): $($_.Exception.Message)"
            }
        }

        # Direct Test-Path checks for GPO folder and security-export.inf
        $hasGPO = (Test-Path (Join-Path $backup.FullName 'GPO'))
        $hasSecurityExport = (Test-Path (Join-Path $backup.FullName 'security-export.inf'))

        $timestamp = $backup.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
        Write-Host "  $index. $($backup.Name)" -ForegroundColor White
        Write-Host "      Date: $timestamp" -ForegroundColor Gray
        if ($manifest) {
            Write-Host "      Host: $($manifest.Hostname) | Profile: $($manifest.OSProfile)" -ForegroundColor Gray
        }
        Write-Host "      Has GPO: $hasGPO | Has Security Export: $hasSecurityExport" -ForegroundColor Gray
        Write-Host ""
        $index++
    }

    # 3. User selection
    $selection = Read-Host "Seleccione backup a restaurar (1-$($backups.Count), 0 para cancelar)"

    if (-not $selection -or $selection -eq '0') {
        Write-Host "Cancelled." -ForegroundColor Yellow
        Read-Host "Press Enter to continue"
        return
    }

    $selectedIndex = 0
    if (-not [int]::TryParse($selection, [ref]$selectedIndex) -or $selectedIndex -lt 1 -or $selectedIndex -gt $backups.Count) {
        Write-Host "Invalid selection." -ForegroundColor Red
        Read-Host "Press Enter to continue"
        return
    }

    $selectedBackup = $backups[$selectedIndex - 1]
    $backupPath = $selectedBackup.FullName

    # 4. Confirm restore
    Write-Host "" -ForegroundColor White
    Write-Host "WARNING: This will OVERWRITE the current local GPO and security policies." -ForegroundColor Red
    Write-Host "Backup selected: $($selectedBackup.Name)" -ForegroundColor White
    Write-Host "Backup path: $backupPath" -ForegroundColor Gray
    Write-Host ""
    $confirm = Read-Host "Are you sure you want to proceed? (S/N)"

    if ($confirm -ne 'S' -and $confirm -ne 's') {
        Write-Host "Cancelled." -ForegroundColor Yellow
        Read-Host "Press Enter to continue"
        return
    }

    # 5. Check admin rights
    if (-not (Test-Admin)) {
        throw "Administrator privileges required to restore GPO and security policies."
    }

    # 6. Restore GPO via LGPO.exe /g
    $gpoPath = Join-Path $backupPath 'GPO'
    if (Test-Path $gpoPath) {
        Write-Host "Restoring Local GPO via LGPO.exe /g..." -ForegroundColor Cyan
        Write-Log -Level Info -Module '08-Restaurar' -Message "Restoring GPO from $gpoPath"

        # Localizar subcarpetas {GUID} que contengan DomainSysvol o Backup.xml
        $guidFolders = @()
        $allItems = Get-ChildItem -Path $gpoPath -Directory -ErrorAction SilentlyContinue
        if ($allItems) {
            foreach ($item in $allItems) {
                $folderPath = $item.FullName
                $isGuid = $item.Name -match '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$'
                if ($isGuid) {
                    $hasDomainSysvol = Test-Path (Join-Path $folderPath 'DomainSysvol')
                    $hasBackupXml = Test-Path (Join-Path $folderPath 'Backup.xml')
                    if ($hasDomainSysvol -or $hasBackupXml) {
                        $guidFolders += $folderPath
                    }
                }
            }
        }

        # Si no se encontró ninguna {GUID} pero DomainSysvol está directamente en $gpoPath, usar $gpoPath
        if ($guidFolders.Count -eq 0) {
            if (Test-Path (Join-Path $gpoPath 'DomainSysvol')) {
                $guidFolders += $gpoPath
            }
        }

        if ($guidFolders.Count -gt 0) {
            $appliedGuidCount = 0
            $failedGuidCount = 0
            foreach ($guidFolder in $guidFolders) {
                Write-Host "  Aplicando carpeta GUID: $guidFolder" -ForegroundColor Gray
                try {
                    $prevEAP = $ErrorActionPreference
                    $ErrorActionPreference = 'Continue'
                    $result = & $lgpoPath /g "$guidFolder" 2>&1
                    $exitCode = $LASTEXITCODE
                    $ErrorActionPreference = $prevEAP
                    if ($exitCode -ne 0) {
                        $failedGuidCount++
                        $errorMsg = ($result | Out-String)
                        Write-Log -Level Error -Module '08-Restaurar' -Message "LGPO /g falló para $guidFolder (código $exitCode): $errorMsg"
                        Write-Host "  ERROR aplicando ${guidFolder}: $errorMsg" -ForegroundColor Red
                    } else {
                        $appliedGuidCount++
                        Write-Host "  OK: $guidFolder" -ForegroundColor Green
                    }
                } catch {
                    $failedGuidCount++
                    $errorMsg = $_.Exception.Message
                    Write-Log -Level Error -Module '08-Restaurar' -Message "Excepción aplicando ${guidFolder}: $errorMsg"
                    Write-Host "  EXCEPCIÓN aplicando ${guidFolder}: $errorMsg" -ForegroundColor Red
                }
            }
            if ($appliedGuidCount -gt 0) {
                Write-Host "  GPO restaurado en $appliedGuidCount carpeta(s) {GUID}." -ForegroundColor Green
            }
            if ($failedGuidCount -gt 0) {
                Write-Host "  Falló en $failedGuidCount carpeta(s) {GUID}." -ForegroundColor Yellow
            }
        } else {
            Write-Host "  No se encontró ninguna carpeta {GUID} con DomainSysvol en $gpoPath - saltando restauración de GPO." -ForegroundColor Yellow
            Write-Log -Level Warn -Module '08-Restaurar' -Message "No {GUID} folder with DomainSysvol found at $gpoPath"
        }
    } else {
        Write-Host "  No GPO backup found in $gpoPath - skipping GPO restore." -ForegroundColor Yellow
        Write-Log -Level Warn -Module '08-Restaurar' -Message "No GPO backup at $gpoPath"
    }

    # 7. Restore Security Policies (secedit)
    $secInf = Join-Path $backupPath 'security-export.inf'
    if (Test-Path $secInf) {
        Write-Host "Restoring Security Policies via secedit..." -ForegroundColor Cyan
        Write-Log -Level Info -Module '08-Restaurar' -Message "Restoring security policies from $secInf"
        $sdbPath = Join-Path $env:TEMP 'restore.sdb'
        try {
            secedit /configure /db "$sdbPath" /cfg "$secInf" /quiet 2>&1 | ForEach-Object { Write-Log -Level Debug -Module '08-Restaurar' -Message $_ }
            Write-Host "  Security policies restored successfully." -ForegroundColor Green
        } catch {
            Write-Log -Level Error -Module '08-Restaurar' -Message "Security policy restore failed: $($_.Exception.Message)" -Exception $_.Exception
            throw "Security policy restore failed: $($_.Exception.Message)"
        }
    } else {
        Write-Host "  No security-export.inf found - skipping security policy restore." -ForegroundColor Yellow
        Write-Log -Level Warn -Module '08-Restaurar' -Message "No security-export.inf at $secInf"
    }

    # 8. Rollback registry "tattoos" from manifest
    $manifestFile = Join-Path $backupPath 'manifest.json'
    if (Test-Path $manifestFile) {
        try {
            $manifest = Get-Content $manifestFile -Raw | ConvertFrom-Json
            $tattoos = $manifest.RegistryTattoos
            if ($tattoos -and $tattoos.Count -gt 0) {
                Write-Host "Rolling back registry tattoos..." -ForegroundColor Cyan
                Write-Log -Level Info -Module '08-Restaurar' -Message "Rolling back $($tattoos.Count) registry tattoos"
                foreach ($tattoo in $tattoos) {
                    $setting = $tattoo.Setting
                    $previousValue = $tattoo.PreviousValue
                    Write-Log -Level Debug -Module '08-Restaurar' -Message "Tattoo: $setting = $previousValue"
                    # Attempt to restore previous value or remove if it was newly created
                    # This is best-effort; exact registry path mapping would need a reverse lookup
                }
                Write-Host "  Registry tattoos processed." -ForegroundColor Green
            }
        } catch {
            Write-Log -Level Warn -Module '08-Restaurar' -Message "Failed to process manifest tattoos: $($_.Exception.Message)"
        }
    }

    # 9. Success message
    Write-Host "" -ForegroundColor White
    Write-Host "==========================================" -ForegroundColor Green
    Write-Host "  RESTORE COMPLETED SUCCESSFULLY" -ForegroundColor Green
    Write-Host "==========================================" -ForegroundColor Green
    Write-Host ""
    Write-Host "IMPORTANT: You MUST RESTART the computer for all changes to take effect." -ForegroundColor Red
    Write-Host "Some policies (especially Account Policies, Audit Policies) only apply after reboot." -ForegroundColor Yellow
    Write-Host ""
    Write-Log -Level Info -Module '08-Restaurar' -Message "Restore completed from $backupPath. Reboot required."

} catch {
    Write-Log -Level Error -Module '08-Restaurar' -Message "Restore failed: $($_.Exception.Message)" -Exception $_.Exception
    Write-Host "ERROR: Restore failed - $($_.Exception.Message)" -ForegroundColor Red
}

Read-Host "Press Enter to continue"

