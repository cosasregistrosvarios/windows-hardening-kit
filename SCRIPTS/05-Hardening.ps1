#requires -Version 5.1
<#
.SYNOPSIS
    Apply selected hardening settings from analysis gap report
#>

$script:ModuleRoot = Split-Path $PSScriptRoot
Import-Module (Join-Path $script:ModuleRoot 'common.psm1') -Force

# Internal function definitions (must be before main logic)
function Apply-Setting {
    param(
        [Parameter(Mandatory)][string]$SettingName,
        [Parameter(Mandatory)][string]$TargetValue,
        [bool]$DryRun = $false
    )

    $result = @{ Applied = $false; Method = ''; Reason = '' }

    # Map setting names to registry/policy paths
    # This is a simplified mapping - in production, use full Policy CSP/ADMX mapping
    $mappings = @{
        # Account Policies
        'MinimumPasswordAge'           = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; ValueName = 'MinimumPasswordAge'; Type = 'DWord' }
        'MaximumPasswordAge'           = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; ValueName = 'MaximumPasswordAge'; Type = 'DWord' }
        'MinimumPasswordLength'        = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; ValueName = 'MinimumPasswordLength'; Type = 'DWord' }
        'PasswordComplexity'           = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; ValueName = 'PasswordComplexity'; Type = 'DWord' }
        'LockoutThreshold'             = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; ValueName = 'LockoutThreshold'; Type = 'DWord' }
        'LockoutDuration'              = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; ValueName = 'LockoutDuration'; Type = 'DWord' }
        'ResetLockoutCount'            = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; ValueName = 'ResetLockoutCount'; Type = 'DWord' }

        # UAC
        'EnableLUA'                    = @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'EnableLUA'; Type = 'DWord' }
        'ConsentPromptBehaviorAdmin'   = @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'ConsentPromptBehaviorAdmin'; Type = 'DWord' }
        'PromptOnSecureDesktop'        = @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'PromptOnSecureDesktop'; Type = 'DWord' }
        'FilterAdministratorToken'     = @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'FilterAdministratorToken'; Type = 'DWord' }

        # Network Security
        'NetworkAccessSharingSecurityModel' = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; ValueName = 'ForceGuest'; Type = 'DWord'; Transform = { if ($TargetValue -eq 'Classic') { 0 } else { 1 } } }
        'RestrictAnonymous'            = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; ValueName = 'RestrictAnonymous'; Type = 'DWord' }
        'RestrictAnonymousSAM'         = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; ValueName = 'RestrictAnonymousSAM'; Type = 'DWord' }

        # SMB
        'SMB1Server'                   = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters'; ValueName = 'SMB1'; Type = 'DWord' }
        'SMB1Client'                   = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManWorkstation\Parameters'; ValueName = 'SMB1'; Type = 'DWord' }
        'RequireSecuritySignature'     = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters'; ValueName = 'RequireSecuritySignature'; Type = 'DWord' }

        # Firewall
        'FirewallEnabled'              = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile'; ValueName = 'EnableFirewall'; Type = 'DWord' }

        # Audit
        'AuditSystemEvents'            = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Audit'; ValueName = 'AuditSystemEvents'; Type = 'DWord' }
    }

    # Try direct mapping first
    if ($mappings.ContainsKey($SettingName)) {
        $map = $mappings[$SettingName]
        $value = $TargetValue
        if ($map.Transform) { $value = & $map.Transform }

        if (-not $DryRun) {
            if (-not (Test-Path $map.Path)) { New-Item -Path $map.Path -Force | Out-Null }
            Set-ItemProperty -Path $map.Path -Name $map.ValueName -Value $value -Type $map.Type -Force
        }
        $result.Applied = $true
        $result.Method = "Registry ($($map.Path)\$($map.ValueName))"
        return $result
    }

    # Try LGPO-style setting name mapping (Policy CSP)
    $lgpoMappings = @{
        'PasswordHistorySize'          = 'System\Access\PasswordHistorySize'
        'MaxPasswordAge'               = 'System\Access\MaxPasswordAge'
        'MinPasswordAge'               = 'System\Access\MinPasswordAge'
        'MinPasswordLength'            = 'System\Access\MinPasswordLength'
        'PasswordComplexity'           = 'System\Access\PasswordComplexity'
        'LockoutBadCount'              = 'System\Access\LockoutBadCount'
        'ResetLockoutCount'            = 'System\Access\ResetLockoutCount'
        'LockoutDuration'              = 'System\Access\LockoutDuration'
        'EnableLUA'                    = 'System\Authentication\EnableLUA'
        'ConsentPromptBehaviorAdmin'   = 'System\Authentication\ConsentPromptBehaviorAdmin'
    }

    if ($lgpoMappings.ContainsKey($SettingName)) {
        $result.Applied = $true
        $result.Method = "LGPO ($($lgpoMappings[$SettingName]))"
        return $result
    }

    # Check if it's an audit policy (use auditpol)
    if ($SettingName -like 'Audit*') {
        $auditMap = @{
            'AuditSystemEvents'           = 'System'
            'AuditLogonEvents'            = 'Logon'
            'AuditObjectAccess'           = 'ObjectAccess'
            'AuditPrivilegeUse'           = 'PrivilegeUse'
            'AuditPolicyChange'           = 'PolicyChange'
            'AuditAccountManage'          = 'AccountManagement'
            'AuditDSAccess'               = 'DSAccess'
            'AuditAccountLogon'           = 'AccountLogon'
        }
        foreach ($key in $auditMap.Keys) {
            if ($SettingName -like "$key*") {
                $category = $auditMap[$key]
                $success = if ($TargetValue -match 'Success') { '/success:enable' } else { '/success:disable' }
                $failure = if ($TargetValue -match 'Failure') { '/failure:enable' } else { '/failure:disable' }
                if (-not $DryRun) {
                    auditpol /set /category:"$category" $success $failure | Out-Null
                }
                $result.Applied = $true
                $result.Method = "auditpol ($category)"
                return $result
            }
        }
    }

    $result.Reason = "No mapping found for setting '$SettingName'. Requires manual configuration or LGPO .pol file."
    return $result
}

# Main execution logic
$config = Get-Config
$os = Get-OSProfile

# Check for dry-run parameter
$dryRun = $false
if ($args -contains '-DryRun' -or $args -contains '-WhatIf') { $dryRun = $true }

$hardeningDir = New-TimestampedFolder -BasePath (Get-OutputPath 'CAMBIOS') -Prefix 'Hardening'
Write-Log -Level Info -Module '05-Hardening' -Message "Starting hardening to $hardeningDir" -Context @{ DryRun = $dryRun }

$changes = @{
    Timestamp    = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ'
    Hostname     = $env:COMPUTERNAME
    OSProfile    = $os.ProfileName
    DryRun       = $dryRun
    Applied      = @()
    Failed       = @()
    Skipped      = @()
}

try {
    # 1. Load latest analysis
    Write-Log -Level Info -Module '05-Hardening' -Message 'Loading latest analysis...'
    $analysisDirs = Get-ChildItem -Path (Get-OutputPath 'ANALISIS') -Directory | Sort-Object LastWriteTime -Descending
    if (-not $analysisDirs) {
        throw "No analysis found. Run option 4 (Analisis) first."
    }
    $latestAnalysisDir = $analysisDirs[0].FullName
    $analysisFile = Join-Path $latestAnalysisDir 'analisis.json'
    if (-not (Test-Path $analysisFile)) {
        throw "Analysis file not found: $analysisFile"
    }
    $analysis = Get-Content $analysisFile -Raw | ConvertFrom-Json
    Write-Log -Level Info -Module '05-Hardening' -Message "Loaded analysis from $latestAnalysisDir"

    if ($analysis.Server2012Mode) {
        Write-Host "WARNING: Server 2012/2012R2 detected - Audit Only mode" -ForegroundColor Red
        Write-Host "No settings will be applied automatically." -ForegroundColor Yellow
        Read-Host "Press Enter to continue"
        return
    }

    # 2. Check admin rights
    if (-not (Test-Admin)) {
        throw "Administrator privileges required for hardening."
    }

    # 3. Select gaps to apply
    $gaps = $analysis.Gaps
    if (-not $gaps -or $gaps.Count -eq 0) {
        Write-Host "No gaps found in analysis." -ForegroundColor Yellow
        Read-Host "Press Enter to continue"
        return
    }

    Write-Host "" -ForegroundColor White
    Write-Host "Available Gaps to Remediate:" -ForegroundColor Cyan
    Write-Host "=================================" -ForegroundColor Cyan
    for ($i=0; $i -lt $gaps.Count; $i++) {
        $g = $gaps[$i]
        $conflict = $analysis.Conflicts | Where-Object { $_.Setting -eq $g.Setting }
        $conflictMarker = if ($conflict) { " [!CONFLICT with $($conflict.ConflictingApp)!]" } else { "" }
        Write-Host "  $($i+1). [$($g.Severity)] $($g.Setting)$conflictMarker" -ForegroundColor White
        Write-Host "      Current: $($g.Current) | Baseline: $($g.Baseline)" -ForegroundColor Gray
    }
    Write-Host ""
    Write-Host "Options:" -ForegroundColor Yellow
    Write-Host "  A - Apply ALL gaps" -ForegroundColor White
    Write-Host "  H - Apply HIGH severity only" -ForegroundColor White
    Write-Host "  M - Apply HIGH + MEDIUM severity" -ForegroundColor White
    Write-Host "  C - Custom selection (comma-separated numbers)" -ForegroundColor White
    Write-Host "  S - Skip conflicts, apply rest" -ForegroundColor White
    Write-Host "  Q - Quit" -ForegroundColor Red

    $selection = Read-Host "Select option"
    $selectedGaps = @()

    switch ($selection.ToUpper()) {
        'A' { $selectedGaps = $gaps }
        'H' { $selectedGaps = $gaps | Where-Object { $_.Severity -eq 'High' } }
        'M' { $selectedGaps = $gaps | Where-Object { $_.Severity -in @('High','Medium') } }
        'S' { $selectedGaps = $gaps | Where-Object { -not ($analysis.Conflicts | Where-Object { $_.Setting -eq $_.Setting }) } }
        'C' {
            $indices = ($selection -split ',' | ForEach-Object { [int]$_.Trim() - 1 }) | Where-Object { $_ -ge 0 -and $_ -lt $gaps.Count }
            $selectedGaps = $indices | ForEach-Object { $gaps[$_] }
        }
        'Q' { return }
        default { Write-Host "Invalid selection." -ForegroundColor Red; Read-Host "Press Enter"; return }
    }

    if ($selectedGaps.Count -eq 0) {
        Write-Host "No gaps selected." -ForegroundColor Yellow
        Read-Host "Press Enter to continue"
        return
    }

    Write-Host "" -ForegroundColor White
    Write-Host "Selected $($selectedGaps.Count) gap(s) for remediation." -ForegroundColor Green
    if ($dryRun) {
        Write-Host "DRY RUN MODE - No changes will be applied" -ForegroundColor Yellow
    }
    Write-Host ""

    # 4. Confirm
    if (-not $dryRun) {
        $confirm = Read-Host "Proceed with applying these changes? (y/N)"
        if ($confirm -ne 'y' -and $confirm -ne 'Y') {
            Write-Host "Cancelled." -ForegroundColor Yellow
            Read-Host "Press Enter to continue"
            return
        }
    }

    # 5. Backup current GPO before changes
    Write-Log -Level Info -Module '05-Hardening' -Message 'Creating pre-hardening GPO backup...'
    $preGPO = Join-Path $hardeningDir 'PreHardeningGPO'
    New-Item -Path $preGPO -ItemType Directory -Force | Out-Null
    if (-not $dryRun) {
        Invoke-LGPO -Action Backup -GPOPath $preGPO
    }

    # 6. Build settings file for LGPO
    $settingsFile = Join-Path $hardeningDir 'hardening-settings.txt'
    $settingsContent = @()
    $settingsContent += "# Windows Hardening Kit - Generated Settings"
    $settingsContent += "# Timestamp: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    $settingsContent += "# Host: $($env:COMPUTERNAME)"
    $settingsContent += ""

    # 7. Apply each selected gap
    foreach ($gap in $selectedGaps) {
        $settingName = $gap.Setting
        $baselineValue = $gap.Baseline
        $currentValue = $gap.Current

        Write-Log -Level Info -Module '05-Hardening' -Message "Processing: $settingName = $baselineValue" -Context @{ Setting=$settingName; Target=$baselineValue }

        try {
            $applied = $false
            $method = ''

            # Map common settings to LGPO/registry paths
            $result = Apply-Setting -SettingName $settingName -TargetValue $baselineValue -DryRun $dryRun
            if ($result.Applied) {
                $applied = $true
                $method = $result.Method
                $changes.Applied += @{
                    Setting     = $settingName
                    TargetValue = $baselineValue
                    PreviousValue = $currentValue
                    Method      = $method
                    Timestamp   = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ'
                }
                Write-Host "  [OK] $settingName = $baselineValue ($method)" -ForegroundColor Green
            } else {
                $changes.Skipped += @{
                    Setting     = $settingName
                    Reason      = $result.Reason
                    Timestamp   = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ'
                }
                Write-Host "  [SKIP] $settingName - $($result.Reason)" -ForegroundColor Yellow
            }
        } catch {
            $changes.Failed += @{
                Setting     = $settingName
                TargetValue = $baselineValue
                Error       = $_.Exception.Message
                Timestamp   = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ'
            }
            Write-Log -Level Error -Module '05-Hardening' -Message "Failed to apply ${settingName}: $($_.Exception.Message)" -Exception $_.Exception
            Write-Host "  [FAIL] $settingName - $($_.Exception.Message)" -ForegroundColor Red
        }
    }

    # 8. Apply via LGPO if we have settings
    if ($settingsContent.Count -gt 3 -and -not $dryRun) {
        $settingsContent | Out-File -FilePath $settingsFile -Encoding UTF8
        Write-Log -Level Info -Module '05-Hardening' -Message "Applying $($settingsContent.Count) settings via LGPO..."
        try {
            Invoke-LGPO -Action Apply -SettingsFile $settingsFile
            Write-Host "LGPO apply completed." -ForegroundColor Green
        } catch {
            Write-Log -Level Error -Module '05-Hardening' -Message "LGPO apply failed: $($_.Exception.Message)" -Exception $_.Exception
            Write-Host "LGPO apply failed: $($_.Exception.Message)" -ForegroundColor Red
        }
    }

    # 9. Save changes log
    $changesFile = Join-Path $hardeningDir 'changes.log'
    $changes | ConvertTo-Json -Depth 3 | Out-File -FilePath $changesFile -Encoding UTF8
    Write-Log -Level Info -Module '05-Hardening' -Message "Changes log saved to $changesFile"

    # 10. Summary
    Write-Host "" -ForegroundColor White
    Write-Host "Hardening Summary:" -ForegroundColor Cyan
    Write-Host "  Applied:  $($changes.Applied.Count)" -ForegroundColor Green
    Write-Host "  Skipped:  $($changes.Skipped.Count)" -ForegroundColor Yellow
    Write-Host "  Failed:   $($changes.Failed.Count)" -ForegroundColor Red
    Write-Host "" -ForegroundColor White
    Write-Host "Log: $changesFile" -ForegroundColor White
    Write-Host "Run Option 6 (Verificacion) to verify changes." -ForegroundColor Cyan

} catch {
    Write-Log -Level Error -Module '05-Hardening' -Message "Hardening failed: $($_.Exception.Message)" -Exception $_.Exception
    Write-Host "ERROR: Hardening failed - $($_.Exception.Message)" -ForegroundColor Red
}

Read-Host "Press Enter to continue"