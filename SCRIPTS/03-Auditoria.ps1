#requires -Version 5.1
<#
.SYNOPSIS
    Perform security audit using secedit and collect security configuration state
#>

$script:ModuleRoot = Split-Path $PSScriptRoot
Import-Module (Join-Path $script:ModuleRoot 'common.psm1') -Force

$config = Get-Config
$os = Get-OSProfile

$auditDir = New-TimestampedFolder -BasePath (Get-OutputPath 'AUDITORIAS') -Prefix 'Auditoria'
Write-Log -Level Info -Module '03-Auditoria' -Message "Starting security audit to $auditDir"

$audit = @{
    Timestamp    = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ'
    Hostname     = $env:COMPUTERNAME
    OSProfile    = $os.ProfileName
    IsDomainJoined = $os.IsDomainJoined
}

try {
    # 1. secedit /analyze against current config
    Write-Log -Level Info -Module '03-Auditoria' -Message 'Running secedit analysis...'
    $currentInf = Join-Path $auditDir 'current-config.inf'
    $analysisLog = Join-Path $auditDir 'secedit-analysis.log'

    secedit /export /cfg "$currentInf" /areas SECURITYPOLICY | Out-Null
    secedit /analyze /db secedit.sdb /cfg "$currentInf" /log "$analysisLog" /quiet | Out-Null

    # Parse analysis results
    $analysisContent = Get-Content $analysisLog -Raw
    $audit.SeceditAnalysis = $analysisContent
    $audit.SeceditLogPath = $analysisLog

    # 2. Account Policies
    Write-Log -Level Info -Module '03-Auditoria' -Message 'Collecting account policies...'
    $accountPol = @{}
    $accountPol.PasswordPolicy = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction SilentlyContinue
    $accountPol.LockoutPolicy = @{
        LockoutThreshold = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'LockoutThreshold' -ErrorAction SilentlyContinue).LockoutThreshold
        LockoutDuration  = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'LockoutDuration' -ErrorAction SilentlyContinue).LockoutDuration
        ResetLockoutCount = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'ResetLockoutCount' -ErrorAction SilentlyContinue).ResetLockoutCount
    }
    $audit.AccountPolicies = $accountPol

    # 3. Audit Policies (via auditpol)
    Write-Log -Level Info -Module '03-Auditoria' -Message 'Collecting audit policies...'
    try {
        $auditPol = auditpol /get /category:* /r | ConvertFrom-Csv -Delimiter ','
        $audit.AuditPolicies = $auditPol
    } catch {
        $audit.AuditPoliciesError = $_.Exception.Message
    }

    # 4. User Rights Assignment
    Write-Log -Level Info -Module '03-Auditoria' -Message 'Collecting user rights...'
    try {
        $userRights = secedit /export /cfg "$($auditDir)\user-rights.inf" /areas USER_RIGHTS 2>&1 | Out-Null
        $rightsContent = Get-Content "$($auditDir)\user-rights.inf" -Raw
        $audit.UserRights = $rightsContent
    } catch {
        $audit.UserRightsError = $_.Exception.Message
    }

    # 5. Security Options (Registry)
    Write-Log -Level Info -Module '03-Auditoria' -Message 'Collecting security options...'
    $secOptions = @{}
    $secKeys = @(
        'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa',
        'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager',
        'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters',
        'HKLM:\SYSTEM\CurrentControlSet\Services\LanManWorkstation\Parameters',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    )
    foreach ($key in $secKeys) {
        if (Test-Path $key) {
            $secOptions[$key.Split('\')[-1]] = Get-ItemProperty $key
        }
    }
    $audit.SecurityOptions = $secOptions

    # 6. Windows Firewall Rules
    Write-Log -Level Info -Module '03-Auditoria' -Message 'Collecting firewall rules...'
    $fwRules = Get-NetFirewallRule | Where-Object { $_.Enabled -eq 'True' } | Select-Object Name, DisplayName, Direction, Action, Profile, Enabled, LocalPort, RemotePort, Protocol, Program | Sort-Object Direction, Name
    $audit.FirewallRules = $fwRules
    $audit.FirewallRuleCount = $fwRules.Count

    # 7. Windows Defender / Antimalware
    Write-Log -Level Info -Module '03-Auditoria' -Message 'Checking Defender status...'
    try {
        $mpPref = Get-MpPreference
        $mpStatus = Get-MpComputerStatus
        $audit.Defender = @{
            RealtimeProtection   = -not $mpPref.DisableRealtimeMonitoring
            BehaviorMonitoring   = -not $mpPref.DisableBehaviorMonitoring
            IOAVProtection       = -not $mpPref.DisableIOAVProtection
            ScriptScanning       = -not $mpPref.DisableScriptScanning
            SignatureLastUpdated = $mpStatus.AntimalwareSignatureLastUpdated
            EngineVersion        = $mpStatus.AMEngineVersion
            PlatformVersion      = $mpStatus.AMProductVersion
            RealTimeScanDirection = $mpPref.RealTimeScanDirection
        }
    } catch {
        $audit.DefenderError = $_.Exception.Message
    }

    # 8. UAC Settings
    Write-Log -Level Info -Module '03-Auditoria' -Message 'Checking UAC settings...'
    $uac = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
    $audit.UAC = @{
        EnableLUA              = $uac.EnableLUA
        ConsentPromptBehaviorAdmin = $uac.ConsentPromptBehaviorAdmin
        PromptOnSecureDesktop  = $uac.PromptOnSecureDesktop
        FilterAdministratorToken = $uac.FilterAdministratorToken
    }

    # 9. SMB Configuration
    Write-Log -Level Info -Module '03-Auditoria' -Message 'Checking SMB settings...'
    $smbServer = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
    $smbClient = Get-SmbClientConfiguration -ErrorAction SilentlyContinue
    $audit.SMB = @{
        Server = if ($smbServer) { @{ EnableSMB1Protocol = $smbServer.EnableSMB1Protocol; EnableSMB2Protocol = $smbServer.EnableSMB2Protocol; RequireSecuritySignature = $smbServer.RequireSecuritySignature } } else { $null }
        Client = if ($smbClient) { @{ EnableSMB1Protocol = $smbClient.EnableSMB1Protocol; EnableSMB2Protocol = $smbClient.EnableSMB2Protocol; RequireSecuritySignature = $smbClient.RequireSecuritySignature } } else { $null }
    }

    # 10. PowerShell Logging / Script Block Logging
    Write-Log -Level Info -Module '03-Auditoria' -Message 'Checking PowerShell logging...'
    $psLogging = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell' -ErrorAction SilentlyContinue
    $audit.PowerShellLogging = @{
        ModuleLogging = $psLogging.ModuleLogging
        ScriptBlockLogging = $psLogging.ScriptBlockLogging
        Transcription = $psLogging.Transcription
    }

    # Save JSON
    $jsonFile = Join-Path $auditDir 'auditoria.json'
    $audit | ConvertTo-Json -Depth 3 | Out-File -FilePath $jsonFile -Encoding UTF8
    Write-Log -Level Info -Module '03-Auditoria' -Message "Audit JSON saved to $jsonFile"

    # Generate HTML Report
    $htmlFile = Join-Path $auditDir 'auditoria-report.html'
    $html = @"
<!DOCTYPE html>
<html><head><meta charset='utf-8'><title>Security Audit Report - $($env:COMPUTERNAME)</title>
<style>
body { font-family: Consolas, monospace; margin: 20px; background: #f5f5f5; }
h1 { color: #2c3e50; border-bottom: 2px solid #3498db; padding-bottom: 10px; }
h2 { color: #34495e; margin-top: 30px; }
h3 { color: #7f8c8d; }
table { border-collapse: collapse; width: 100%; margin: 10px 0; background: white; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
th { background: #3498db; color: white; }
tr:nth-child(even) { background: #f9f9f9; }
.pass { color: #27ae60; font-weight: bold; }
.fail { color: #e74c3c; font-weight: bold; }
.warn { color: #f39c12; font-weight: bold; }
pre { background: #2c3e50; color: #ecf0f1; padding: 15px; overflow-x: auto; border-radius: 4px; }
.summary { background: white; padding: 20px; border-radius: 4px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); margin-bottom: 20px; }
</style></head><body>
<h1>Security Audit Report</h1>
<div class='summary'>
<p><strong>Host:</strong> $($env:COMPUTERNAME)</p>
<p><strong>OS Profile:</strong> $($os.ProfileName)</p>
<p><strong>Domain Joined:</strong> $($os.IsDomainJoined)</p>
<p><strong>Audit Date:</strong> $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</p>
</div>
"@

    # Account Policies Section - extract from current-config.inf
    $html += "<h2>Account Policies</h2><table><tr><th>Policy</th><th>Value</th></tr>"
    $lockout = $audit.AccountPolicies.LockoutPolicy
    # Parse LockoutBadCount, LockoutDuration, ResetLockoutCount from secedit export
    $seceditContent = Get-Content $currentInf -Raw
    if ($seceditContent -match 'LockoutBadCount\s*=\s*(\d+)') { $lockoutBad = $matches[1] } else { $lockoutBad = $lockout.LockoutThreshold }
    if ($seceditContent -match 'LockoutDuration\s*=\s*([-\d]+)') { $lockoutDur = $matches[1] } else { $lockoutDur = $lockout.LockoutDuration }
    if ($seceditContent -match 'ResetLockoutCount\s*=\s*(\d+)') { $resetCount = $matches[1] } else { $resetCount = $lockout.ResetLockoutCount }
    $html += "<tr><td>Lockout Threshold (LockoutBadCount)</td><td class='$(if ($lockoutBad -and [int]$lockoutBad -gt 0) { 'pass' } else { 'fail' })'>$lockoutBad</td></tr>"
    $html += "<tr><td>Lockout Duration (min)</td><td>$lockoutDur</td></tr>"
    $html += "<tr><td>Reset Lockout Count (min)</td><td>$resetCount</td></tr>"
    $html += "</table>"

    # Audit Policies Section - use index-based access for localized column names
    $html += "<h2>Audit Policies</h2><table><tr><th>Category</th><th>Subcategory</th><th>Setting</th></tr>"
    if ($audit.AuditPolicies) {
        foreach ($ap in $audit.AuditPolicies) {
            $props = $ap.PSObject.Properties.Value
            $cat = if ($props.Count -gt 0) { $props[0] } else { '' }
            $subcat = if ($props.Count -gt 1) { $props[1] } else { '' }
            $setting = if ($props.Count -gt 2) { $props[2] } else { '' }
            $css = if ($setting -match 'Success|Failure') { 'pass' } elseif ($setting -eq 'No Auditing') { 'fail' } else { '' }
            $html += "<tr><td>$cat</td><td>$subcat</td><td class='$css'>$setting</td></tr>"
        }
    }
    $html += "</table>"

    # Firewall Section
    $html += "<h2>Firewall Rules (Enabled)</h2><table><tr><th>Name</th><th>Direction</th><th>Action</th><th>Profile</th><th>Ports</th></tr>"
    foreach ($fw in ($audit.FirewallRules | Select-Object -First 50)) {
        $html += "<tr><td>$($fw.DisplayName)</td><td>$($fw.Direction)</td><td>$($fw.Action)</td><td>$($fw.Profile)</td><td>$($fw.LocalPort)</td></tr>"
    }
    $html += "</table><p>Showing first 50 of $($audit.FirewallRuleCount) rules.</p>"

    # Defender Section - use GetEnumerator for clean key/value pairs
    $html += "<h2>Windows Defender</h2><table><tr><th>Setting</th><th>Value</th></tr>"
    if ($audit.Defender) {
        foreach ($prop in $audit.Defender.PSObject.Properties) {
            if ($prop.Name -in @('IsReadOnly','Keys','Values','Count','SyncRoot','IsFixedSize','IsSynchronized')) { continue }
            $css = if ($prop.Value -eq $true -or $prop.Value -eq 'Enabled') { 'pass' } elseif ($prop.Value -eq $false -or $prop.Value -eq 'Disabled') { 'fail' } else { '' }
            $html += "<tr><td>$($prop.Name)</td><td class='$css'>$($prop.Value)</td></tr>"
        }
    }
    $html += "</table>"

    # UAC Section - use GetEnumerator for clean key/value pairs
    $html += "<h2>UAC Settings</h2><table><tr><th>Setting</th><th>Value</th></tr>"
    foreach ($prop in $audit.UAC.PSObject.Properties) {
        if ($prop.Name -in @('IsReadOnly','Keys','Values','Count','SyncRoot','IsFixedSize','IsSynchronized')) { continue }
        $css = if ($prop.Value -eq 1 -or $prop.Value -eq $true) { 'pass' } elseif ($prop.Value -eq 0 -or $prop.Value -eq $false) { 'fail' } else { '' }
        $html += "<tr><td>$($prop.Name)</td><td class='$css'>$($prop.Value)</td></tr>"
    }
    $html += "</table>"

    # SMB Section - use GetEnumerator for clean key/value pairs
    $html += "<h2>SMB Configuration</h2><table><tr><th>Component</th><th>Setting</th><th>Value</th></tr>"
    if ($audit.SMB.Server) {
        foreach ($prop in $audit.SMB.Server.PSObject.Properties) {
            if ($prop.Name -in @('IsReadOnly','Keys','Values','Count','SyncRoot','IsFixedSize','IsSynchronized')) { continue }
            $css = if ($prop.Name -like '*SMB1*' -and $prop.Value -eq $true) { 'fail' } elseif ($prop.Name -like '*SecuritySignature*' -and $prop.Value -eq $true) { 'pass' } else { '' }
            $html += "<tr><td>Server</td><td>$($prop.Name)</td><td class='$css'>$($prop.Value)</td></tr>"
        }
    }
    if ($audit.SMB.Client) {
        foreach ($prop in $audit.SMB.Client.PSObject.Properties) {
            if ($prop.Name -in @('IsReadOnly','Keys','Values','Count','SyncRoot','IsFixedSize','IsSynchronized')) { continue }
            $css = if ($prop.Name -like '*SMB1*' -and $prop.Value -eq $true) { 'fail' } elseif ($prop.Name -like '*SecuritySignature*' -and $prop.Value -eq $true) { 'pass' } else { '' }
            $html += "<tr><td>Client</td><td>$($prop.Name)</td><td class='$css'>$($prop.Value)</td></tr>"
        }
    }
    $html += "</table>"

    $html += "</body></html>"
    $html | Out-File -FilePath $htmlFile -Encoding UTF8
    Write-Log -Level Info -Module '03-Auditoria' -Message "HTML report saved to $htmlFile"

    Write-Host "Security audit completed!" -ForegroundColor Green
    Write-Host "JSON: $jsonFile" -ForegroundColor White
    Write-Host "HTML: $htmlFile" -ForegroundColor White

} catch {
    Write-Log -Level Error -Module '03-Auditoria' -Message "Audit failed: $($_.Exception.Message)" -Exception $_.Exception
    Write-Host "ERROR: Audit failed - $($_.Exception.Message)" -ForegroundColor Red
}

Read-Host "Press Enter to continue"