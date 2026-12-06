#requires -Version 5.1
<#
.SYNOPSIS
    Backup local configuration (GPO, registry, ACLs) before hardening
#>

$script:ModuleRoot = Split-Path $PSScriptRoot
Import-Module (Join-Path $script:ModuleRoot 'common.psm1') -Force

$config = Get-Config
$os = Get-OSProfile

$backupDir = New-TimestampedFolder -BasePath (Get-OutputPath 'BACKUP-LOCAL') -Prefix 'Backup'
Write-Log -Level Info -Module '01-Backup' -Message "Starting backup to $backupDir"

$manifest = @{
    Timestamp    = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ'
    Hostname     = $env:COMPUTERNAME
    OSProfile    = $os.ProfileName
    OSVersion    = $os.Version.ToString()
    IsDomainJoined = $os.IsDomainJoined
    Components   = @()
}

try {
    # 1. Backup Local GPO using LGPO
    Write-Log -Level Info -Module '01-Backup' -Message 'Backing up Local GPO...'
    $gpoBackupDir = Join-Path $backupDir 'GPO'
    New-Item -Path $gpoBackupDir -ItemType Directory -Force | Out-Null
    try {
        Invoke-LGPO -Action Backup -GPOPath $gpoBackupDir
        $manifest.Components += @{ Name = 'LocalGPO'; Status = 'Success'; Path = $gpoBackupDir }
        Write-Log -Level Info -Module '01-Backup' -Message "GPO backed up to $gpoBackupDir"
    } catch {
        $manifest.Components += @{ Name = 'LocalGPO'; Status = 'Failed'; Error = $_.Exception.Message }
        Write-Log -Level Error -Module '01-Backup' -Message "GPO backup failed: $($_.Exception.Message)"
    }

    # 2. Export Security Configuration (secedit)
    Write-Log -Level Info -Module '01-Backup' -Message 'Exporting security configuration...'
    $secExport = Join-Path $backupDir 'security-export.inf'
    try {
        secedit /export /cfg "$secExport" /areas SECURITYPOLICY | Out-Null
        $manifest.Components += @{ Name = 'SecurityConfig'; Status = 'Success'; Path = $secExport }
        Write-Log -Level Info -Module '01-Backup' -Message "Security config exported to $secExport"
    } catch {
        $manifest.Components += @{ Name = 'SecurityConfig'; Status = 'Failed'; Error = $_.Exception.Message }
        Write-Log -Level Error -Module '01-Backup' -Message "Security export failed: $($_.Exception.Message)"
    }

    # 3. Backup ACLs on critical paths (root folders only, no recursion)
    Write-Log -Level Info -Module '01-Backup' -Message 'Backing up critical ACLs...'
    $aclDir = Join-Path $backupDir 'ACLs'
    New-Item -Path $aclDir -ItemType Directory -Force | Out-Null

    $criticalPaths = @(
        'C:\Windows\System32',
        'C:\Windows\SysWOW64',
        'C:\Program Files',
        'C:\Program Files (x86)',
        'C:\Users',
        'C:\ProgramData'
    )

    foreach ($path in $criticalPaths) {
        if (Test-Path $path) {
            $safeName = $path.Replace(':', '').Replace('\', '_').Trim('_')
            $aclFile = Join-Path $aclDir "$safeName.acl"
            try {
                # Save only the folder's own ACL (no /t recursion), suppress errors on junctions
                icacls "$path" /save "$aclFile" /c /q 2>$null | Out-Null
                $manifest.Components += @{ Name = "ACL_$safeName"; Status = 'Success'; Path = $aclFile }
            } catch {
                $manifest.Components += @{ Name = "ACL_$safeName"; Status = 'Failed'; Error = $_.Exception.Message }
            }
        }
    }
    Write-Log -Level Info -Module '01-Backup' -Message "ACLs backed up to $aclDir"

    # 4. Export Registry Security Hives
    Write-Log -Level Info -Module '01-Backup' -Message 'Exporting registry security...'
    $regDir = Join-Path $backupDir 'Registry'
    New-Item -Path $regDir -ItemType Directory -Force | Out-Null
    try {
        reg save HKLM\SECURITY "$regDir\SECURITY.hiv" /y | Out-Null
        reg save HKLM\SAM "$regDir\SAM.hiv" /y | Out-Null
        $manifest.Components += @{ Name = 'RegistrySecurity'; Status = 'Success'; Path = $regDir }
    } catch {
        $manifest.Components += @{ Name = 'RegistrySecurity'; Status = 'Failed'; Error = $_.Exception.Message }
    }

    # 5. Save Manifest
    $manifestFile = Join-Path $backupDir 'manifest.json'
    $manifest | ConvertTo-Json -Depth 3 | Out-File -FilePath $manifestFile -Encoding UTF8
    Write-Log -Level Info -Module '01-Backup' -Message "Manifest saved to $manifestFile"

    Write-Host "Backup completed successfully!" -ForegroundColor Green
    Write-Host "Location: $backupDir" -ForegroundColor White
    Write-Host "Manifest: $manifestFile" -ForegroundColor White

} catch {
    Write-Log -Level Error -Module '01-Backup' -Message "Backup failed: $($_.Exception.Message)" -Exception $_.Exception
    Write-Host "ERROR: Backup failed - $($_.Exception.Message)" -ForegroundColor Red
}

Read-Host "Press Enter to continue"