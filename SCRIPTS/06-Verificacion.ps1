#requires -Version 5.1
<#
.SYNOPSIS
    Verify hardening changes by comparing before/after state
#>

$script:ModuleRoot = Split-Path $PSScriptRoot
Import-Module (Join-Path $script:ModuleRoot 'common.psm1') -Force

# Internal function definitions (must be before main logic)
function Get-CurrentSettingValue {
    param([Parameter(Mandatory)][string]$SettingName)

    $mappings = @{
        'MinimumPasswordAge'           = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; ValueName = 'MinimumPasswordAge' }
        'MaximumPasswordAge'           = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; ValueName = 'MaximumPasswordAge' }
        'MinimumPasswordLength'        = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; ValueName = 'MinimumPasswordLength' }
        'PasswordComplexity'           = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; ValueName = 'PasswordComplexity' }
        'LockoutThreshold'             = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; ValueName = 'LockoutThreshold' }
        'LockoutDuration'              = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; ValueName = 'LockoutDuration' }
        'ResetLockoutCount'            = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; ValueName = 'ResetLockoutCount' }
        'EnableLUA'                    = @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'EnableLUA' }
        'ConsentPromptBehaviorAdmin'   = @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'ConsentPromptBehaviorAdmin' }
        'PromptOnSecureDesktop'        = @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'PromptOnSecureDesktop' }
        'FilterAdministratorToken'     = @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'FilterAdministratorToken' }
        'NetworkAccessSharingSecurityModel' = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; ValueName = 'ForceGuest'; Transform = { if ($_.ForceGuest -eq 0) { 'Classic' } else { 'GuestOnly' } } }
        'RestrictAnonymous'            = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; ValueName = 'RestrictAnonymous' }
        'RestrictAnonymousSAM'         = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; ValueName = 'RestrictAnonymousSAM' }
        'SMB1Server'                   = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters'; ValueName = 'SMB1' }
        'SMB1Client'                   = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManWorkstation\Parameters'; ValueName = 'SMB1' }
        'RequireSecuritySignature'     = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters'; ValueName = 'RequireSecuritySignature' }
        'FirewallEnabled'              = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile'; ValueName = 'EnableFirewall' }
    }

    if ($mappings.ContainsKey($SettingName)) {
        $map = $mappings[$SettingName]
        if (Test-Path $map.Path) {
            $val = (Get-ItemProperty -Path $map.Path -Name $map.ValueName -ErrorAction SilentlyContinue).($map.ValueName)
            if ($map.Transform) { return & $map.Transform @{ ForceGuest = $val } }
            return $val
        }
    }

    # Audit policies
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
                $result = auditpol /get /category:"$($auditMap[$key])" /r | ConvertFrom-Csv -Delimiter ','
                return $result.InclusionSetting
            }
        }
    }

    throw "No mapping for $SettingName"
}

function Generate-VerificationHTML {
    param($Verification, $PreGPO, $PostGPO)

    $html = @"
<!DOCTYPE html>
<html><head><meta charset='utf-8'><title>Verification Report - $($env:COMPUTERNAME)</title>
<style>
body { font-family: Consolas, monospace; margin: 20px; background: #f5f5f5; }
h1 { color: #2c3e50; border-bottom: 2px solid #3498db; padding-bottom: 10px; }
h2 { color: #34495e; margin-top: 30px; }
table { border-collapse: collapse; width: 100%; margin: 10px 0; background: white; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
th { background: #3498db; color: white; }
tr:nth-child(even) { background: #f9f9f9; }
.pass { color: #27ae60; font-weight: bold; }
.fail { color: #e74c3c; font-weight: bold; }
.warn { color: #f39c12; font-weight: bold; }
.summary { background: white; padding: 20px; border-radius: 4px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); margin-bottom: 20px; }
.badge { display: inline-block; padding: 4px 8px; border-radius: 3px; font-size: 12px; font-weight: bold; }
.badge-pass { background: #27ae60; color: white; }
.badge-fail { background: #e74c3c; color: white; }
.badge-warn { background: #f39c12; color: white; }
</style></head><body>
<h1>Hardening Verification Report</h1>
<div class='summary'>
<p><strong>Host:</strong> $($env:COMPUTERNAME)</p>
<p><strong>OS Profile:</strong> $($os.ProfileName)</p>
<p><strong>Verification Date:</strong> $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</p>
<p><strong>Hardening Run:</strong> $($Verification.Timestamp)</p>
</div>

<h2>Summary</h2>
<table><tr><th>Metric</th><th>Count</th></tr>
<tr><td>Passed</td><td class='pass'>$($Verification.Summary.Passed)</td></tr>
<tr><td>Failed</td><td class='fail'>$($Verification.Summary.Failed)</td></tr>
<tr><td>Warnings</td><td class='warn'>$($Verification.Summary.Warnings)</td></tr>
<tr><td>Total Checks</td><td>$($Verification.Checks.Count)</td></tr>
</table>

<h2>Applied Settings Verification</h2>
<table><tr><th>Setting</th><th>Target</th><th>Actual</th><th>Method</th><th>Status</th></tr>
"@

    foreach ($check in $Verification.Checks) {
        $css = switch ($check.Status) { 'Passed' { 'pass' } 'Failed' { 'fail' } 'Warning' { 'warn' } default { '' } }
        $badge = switch ($check.Status) { 'Passed' { '<span class="badge badge-pass">PASS</span>' } 'Failed' { '<span class="badge badge-fail">FAIL</span>' } 'Warning' { '<span class="badge badge-warn">WARN</span>' } default { '<span class="badge">UNKNOWN</span>' } }
        $html += "<tr><td>$($check.Setting)</td><td>$($check.TargetValue)</td><td>$($check.ActualValue)</td><td>$($check.Method)</td><td class='$css'>$badge</td></tr>"
    }

    $html += @"
</table>

<h2>GPO Comparison</h2>
<table><tr><th>Item</th><th>Value</th></tr>
<tr><td>Pre-Hardening GPO</td><td>$PreGPO</td></tr>
<tr><td>Post-Hardening GPO</td><td>$PostGPO</td></tr>
<tr><td>GPO Differences</td><td>$($Verification.GPOChanges)</td></tr>
</table>

<h2>Post-Hardening Audit</h2>
<p>Secedit analysis log: $($Verification.PostAuditLog)</p>

<h2>Critical Services</h2>
<table><tr><th>Service</th><th>Status</th><th>Verified</th></tr>
"@

    $svcChecks = $Verification.Checks | Where-Object { $_.Setting -like 'Service_*' }
    foreach ($sc in $svcChecks) {
        $css = if ($sc.Verified) { 'pass' } else { 'fail' }
        $badge = if ($sc.Verified) { '<span class="badge badge-pass">RUNNING</span>' } else { '<span class="badge badge-fail">STOPPED</span>' }
        $html += "<tr><td>$($sc.Setting.Replace('Service_',''))</td><td>$($sc.ActualValue)</td><td class='$css'>$badge</td></tr>"
    }

    $html += @"
</table>

<h2>Windows Defender</h2>
<table><tr><th>Feature</th><th>Enabled</th><th>Status</th></tr>
"@

    $defChecks = $Verification.Checks | Where-Object { $_.Setting -like 'Defender_*' }
    foreach ($dc in $defChecks) {
        $css = if ($dc.Verified) { 'pass' } else { 'fail' }
        $badge = if ($dc.Verified) { '<span class="badge badge-pass">ON</span>' } else { '<span class="badge badge-fail">OFF</span>' }
        $html += "<tr><td>$($dc.Setting.Replace('Defender_',''))</td><td>$($dc.ActualValue)</td><td class='$css'>$badge</td></tr>"
    }

    $html += @"
</table>

<h2>Firewall Profiles</h2>
<table><tr><th>Profile</th><th>Enabled</th><th>Status</th></tr>
"@

    $fwChecks = $Verification.Checks | Where-Object { $_.Setting -like 'Firewall_*' }
    foreach ($fc in $fwChecks) {
        $css = if ($fc.Verified) { 'pass' } else { 'fail' }
        $badge = if ($fc.Verified) { '<span class="badge badge-pass">ON</span>' } { '<span class="badge badge-fail">OFF</span>' }
        $html += "<tr><td>$($fc.Setting.Replace('Firewall_',''))</td><td>$($fc.ActualValue)</td><td class='$css'>$badge</td></tr>"
    }

    $html += "</table></body></html>"
    return $html
}

# Main execution logic
$config = Get-Config
$os = Get-OSProfile

$verifyDir = New-TimestampedFolder -BasePath (Get-OutputPath 'VERIFICACIONES') -Prefix 'Verificacion'
Write-Log -Level Info -Module '06-Verificacion' -Message "Starting verification to $verifyDir"

$verification = @{
    Timestamp    = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ'
    Hostname     = $env:COMPUTERNAME
    OSProfile    = $os.ProfileName
    Checks       = @()
    Summary      = @{ Passed = 0; Failed = 0; Warnings = 0 }
}

try {
    # 1. Load latest hardening changes
    Write-Log -Level Info -Module '06-Verificacion' -Message 'Loading hardening changes...'
    $changeDirs = Get-ChildItem -Path (Get-OutputPath 'CAMBIOS') -Directory | Sort-Object LastWriteTime -Descending
    if (-not $changeDirs) {
        Write-Host "No hay cambios registrados para verificar. El sistema ya cumplía con la línea base." -ForegroundColor Green
        Write-Log -Level Info -Module '06-Verificacion' -Message 'No hardening changes directory found - system already compliant'
        Read-Host "Press Enter to continue"
        return
    }
    $latestChangeDir = $changeDirs[0].FullName
    $changesFile = Join-Path $latestChangeDir 'changes.log'
    if (-not (Test-Path $changesFile)) {
        Write-Host "No hay cambios registrados para verificar. El sistema ya cumplía con la línea base." -ForegroundColor Green
        Write-Log -Level Info -Module '06-Verificacion' -Message 'No changes.log found - system already compliant'
        Read-Host "Press Enter to continue"
        return
    }
    $changes = Get-Content $changesFile -Raw | ConvertFrom-Json
    if (-not $changes.Applied -or $changes.Applied.Count -eq 0) {
        Write-Host "No hay cambios registrados para verificar. El sistema ya cumplía con la línea base." -ForegroundColor Green
        Write-Log -Level Info -Module '06-Verificacion' -Message 'No applied changes found - system already compliant'
        Read-Host "Press Enter to continue"
        return
    }
    Write-Log -Level Info -Module '06-Verificacion' -Message "Loaded changes from $latestChangeDir"

    # 2. Load pre-hardening GPO backup
    $preGPO = Join-Path $latestChangeDir 'PreHardeningGPO'
    if (-not (Test-Path $preGPO)) {
        Write-Log -Level Warn -Module '06-Verificacion' -Message "Pre-hardening GPO backup not found at $preGPO"
    }

    # 3. Backup current GPO for comparison
    Write-Log -Level Info -Module '06-Verificacion' -Message 'Backing up current GPO...'
    $postGPO = Join-Path $verifyDir 'PostHardeningGPO'
    New-Item -Path $postGPO -ItemType Directory -Force | Out-Null
    Invoke-LGPO -Action Backup -GPOPath $postGPO
    $verification.PostGPOPath = $postGPO

    # 4. Compare GPOs using Policy Analyzer if pre-GPO exists
    if (Test-Path $preGPO) {
        Write-Log -Level Info -Module '06-Verificacion' -Message 'Comparing GPOs with Policy Analyzer...'
        try {
            $diffFile = Invoke-PolicyAnalyzer -CurrentGPO $preGPO -BaselineGPO $postGPO -OutputPath $verifyDir -Format 'Excel'
            $verification.GPODiffFile = $diffFile

            $csvFile = Invoke-PolicyAnalyzer -CurrentGPO $preGPO -BaselineGPO $postGPO -OutputPath $verifyDir -Format 'CSV'
            if (Test-Path $csvFile) {
                $diffData = Import-Csv $csvFile
                $changed = $diffData | Where-Object { $_.Match -eq 'False' -or $_.Match -eq 'No' }
                $verification.GPOChanges = $changed.Count
                Write-Log -Level Info -Module '06-Verificacion' -Message "GPO differences found: $($changed.Count)"
            }
        } catch {
            Write-Log -Level Warn -Module '06-Verificacion' -Message "Policy Analyzer comparison failed: $($_.Exception.Message)"
            $verification.GPODiffError = $_.Exception.Message
        }
    }

    # 5. Verify each applied setting
    Write-Log -Level Info -Module '06-Verificacion' -Message 'Verifying applied settings...'
    foreach ($applied in $changes.Applied) {
        $setting = $applied.Setting
        $target = $applied.TargetValue
        $method = $applied.Method

        $check = @{
            Setting      = $setting
            TargetValue  = $target
            Method       = $method
            Verified     = $false
            ActualValue  = $null
            Status       = 'Unknown'
        }

        try {
            $actual = Get-CurrentSettingValue -SettingName $setting
            $check.ActualValue = $actual
            $check.Verified = ($actual -eq $target -or $actual.ToString() -eq $target.ToString())
            $check.Status = if ($check.Verified) { 'Passed' } else { 'Failed' }

            if ($check.Verified) {
                $verification.Summary.Passed++
                Write-Log -Level Info -Module '06-Verificacion' -Message "VERIFIED: $setting = $actual"
            } else {
                $verification.Summary.Failed++
                Write-Log -Level Warn -Module '06-Verificacion' -Message "MISMATCH: $setting - Expected: $target, Actual: $actual"
            }
        } catch {
            $check.Status = 'Error'
            $check.Error = $_.Exception.Message
            $verification.Summary.Warnings++
            Write-Log -Level Warn -Module '06-Verificacion' -Message "Cannot verify ${setting}: $($_.Exception.Message)"
        }

        $verification.Checks += $check
    }

    # 6. Re-run security audit (quick)
    Write-Log -Level Info -Module '06-Verificacion' -Message 'Running post-hardening security audit...'
    $auditDir = New-TimestampedFolder -BasePath (Get-OutputPath 'AUDITORIAS') -Prefix 'PostHardening'
    $currentInf = Join-Path $auditDir 'current-config.inf'
    $analysisLog = Join-Path $auditDir 'secedit-analysis.log'
    secedit /export /cfg "$currentInf" /areas SECURITYPOLICY | Out-Null
    secedit /analyze /db secedit.sdb /cfg "$currentInf" /log "$analysisLog" /quiet | Out-Null
    $verification.PostAuditLog = $analysisLog

    # 7. Check critical services
    Write-Log -Level Info -Module '06-Verificacion' -Message 'Checking critical services...'
    $criticalServices = @('wuauserv', 'WinDefend', 'MpsSvc', 'EventLog', 'Schedule', 'WinRM')
    foreach ($svcName in $criticalServices) {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($svc) {
            $check = @{
                Setting      = "Service_$svcName"
                TargetValue  = 'Running'
                ActualValue  = $svc.Status
                Verified     = ($svc.Status -eq 'Running')
                Status       = if ($svc.Status -eq 'Running') { 'Passed' } else { 'Failed' }
            }
            $verification.Checks += $check
            if ($check.Verified) { $verification.Summary.Passed++ } else { $verification.Summary.Failed++ }
        }
    }

    # 8. Verify Windows Defender is active
    try {
        $mpPref = Get-MpPreference
        $mpStatus = Get-MpComputerStatus
        $defenderChecks = @(
            @{ Name = 'Defender_RealTime'; Value = -not $mpPref.DisableRealtimeMonitoring; Target = $true }
            @{ Name = 'Defender_Behavior'; Value = -not $mpPref.DisableBehaviorMonitoring; Target = $true }
            @{ Name = 'Defender_IOAV'; Value = -not $mpPref.DisableIOAVProtection; Target = $true }
        )
        foreach ($dc in $defenderChecks) {
            $check = @{
                Setting      = $dc.Name
                TargetValue  = $dc.Target
                ActualValue  = $dc.Value
                Verified     = ($dc.Value -eq $dc.Target)
                Status       = if ($dc.Value -eq $dc.Target) { 'Passed' } else { 'Failed' }
            }
            $verification.Checks += $check
            if ($check.Verified) { $verification.Summary.Passed++ } else { $verification.Summary.Failed++ }
        }
    } catch {
        Write-Log -Level Warn -Module '06-Verificacion' -Message "Defender check failed: $($_.Exception.Message)"
    }

    # 9. Verify Firewall is enabled
    $fwProfiles = Get-NetFirewallProfile
    foreach ($profile in $fwProfiles) {
        $check = @{
            Setting      = "Firewall_$($profile.Name)"
            TargetValue  = $true
            ActualValue  = $profile.Enabled
            Verified     = ($profile.Enabled -eq 'True')
            Status       = if ($profile.Enabled -eq 'True') { 'Passed' } else { 'Failed' }
        }
        $verification.Checks += $check
        if ($check.Verified) { $verification.Summary.Passed++ } else { $verification.Summary.Failed++ }
    }

    # 10. Save verification results
    $jsonFile = Join-Path $verifyDir 'verificacion.json'
    $verification | ConvertTo-Json -Depth 3 | Out-File -FilePath $jsonFile -Encoding UTF8
    Write-Log -Level Info -Module '06-Verificacion' -Message "Verification JSON saved to $jsonFile"

    # 11. Generate HTML Report
    $htmlFile = Join-Path $verifyDir 'verification-report.html'
    $html = Generate-VerificationHTML -Verification $verification -PreGPO $preGPO -PostGPO $postGPO
    $html | Out-File -FilePath $htmlFile -Encoding UTF8
    Write-Log -Level Info -Module '06-Verificacion' -Message "HTML report saved to $htmlFile"

    # 12. Display Summary
    Write-Host "" -ForegroundColor White
    Write-Host "Verification Complete!" -ForegroundColor Cyan
    Write-Host "Summary:" -ForegroundColor White
    Write-Host "  Passed:  $($verification.Summary.Passed)" -ForegroundColor Green
    Write-Host "  Failed:  $($verification.Summary.Failed)" -ForegroundColor Red
    Write-Host "  Warnings: $($verification.Summary.Warnings)" -ForegroundColor Yellow
    Write-Host "" -ForegroundColor White
    Write-Host "Reports:" -ForegroundColor Cyan
    Write-Host "  JSON:  $jsonFile" -ForegroundColor White
    Write-Host "  HTML:  $htmlFile" -ForegroundColor White
    if ($verification.GPODiffFile) {
        Write-Host "  GPO Diff: $($verification.GPODiffFile)" -ForegroundColor White
    }

    # Show failed checks
    $failed = $verification.Checks | Where-Object { $_.Status -eq 'Failed' }
    if ($failed.Count -gt 0) {
        Write-Host "" -ForegroundColor White
        Write-Host "Failed Checks:" -ForegroundColor Red
        foreach ($f in $failed) {
            Write-Host "  [$($f.Setting)] Expected: $($f.TargetValue) | Actual: $($f.ActualValue)" -ForegroundColor White
        }
    }

} catch {
    Write-Log -Level Error -Module '06-Verificacion' -Message "Verification failed: $($_.Exception.Message)" -Exception $_.Exception
    Write-Host "ERROR: Verification failed - $($_.Exception.Message)" -ForegroundColor Red
}

Read-Host "Press Enter to continue"