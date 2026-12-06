#requires -Version 5.1
<#
.SYNOPSIS
    Generate comprehensive HTML/CSV reports and maintain history
#>

$script:ModuleRoot = Split-Path $PSScriptRoot
Import-Module (Join-Path $script:ModuleRoot 'common.psm1') -Force

# Internal function definitions (must be before main logic)
function Generate-FullHTMLReport {
    param($Report, $DataSources)

    $exec = $Report.ExecutiveSummary
    $os = $Report.OSProfile
    $hostName = $Report.Hostname
    $timestamp = $Report.Timestamp

    $html = @"
<!DOCTYPE html>
<html><head><meta charset='utf-8'><title>Windows Hardening Report - $hostName</title>
<style>
body { font-family: 'Segoe UI', Consolas, monospace; margin: 0; background: #f8f9fa; color: #333; }
.header { background: linear-gradient(135deg, #2c3e50 0%, #3498db 100%); color: white; padding: 30px; }
.header h1 { margin: 0; font-size: 28px; font-weight: 300; }
.header .meta { opacity: 0.9; font-size: 14px; margin-top: 10px; }
.container { max-width: 1200px; margin: 0 auto; padding: 30px 20px; }
.section { background: white; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); margin-bottom: 24px; overflow: hidden; }
.section-header { background: #f8f9fa; border-bottom: 1px solid #eee; padding: 20px 24px; }
.section-header h2 { margin: 0; font-size: 18px; font-weight: 500; color: #2c3e50; display: flex; align-items: center; gap: 12px; }
.section-header h2::before { content: ''; width: 4px; height: 24px; background: #3498db; }
.section-body { padding: 24px; }
.summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }
.summary-card { background: #f8f9fa; border-radius: 8px; padding: 20px; border-left: 4px solid #3498db; }
.summary-card.warning { border-left-color: #f39c12; }
.summary-card.danger { border-left-color: #e74c3c; }
.summary-card.success { border-left-color: #27ae60; }
.summary-card .label { font-size: 12px; text-transform: uppercase; color: #7f8c8d; letter-spacing: 0.5px; }
.summary-card .value { font-size: 32px; font-weight: 600; color: #2c3e50; margin-top: 8px; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 12px 16px; text-align: left; border-bottom: 1px solid #eee; }
th { background: #f8f9fa; font-weight: 600; color: #34495e; font-size: 13px; text-transform: uppercase; letter-spacing: 0.5px; }
tr:hover td { background: #fafafa; }
.badge { display: inline-block; padding: 4px 10px; border-radius: 12px; font-size: 11px; font-weight: 600; text-transform: uppercase; }
.badge-high { background: #fadbd8; color: #c0392b; }
.badge-medium { background: #fdebd0; color: #d35400; }
.badge-low { background: #d6eaf8; color: #2980b9; }
.badge-pass { background: #d5f5e3; color: #27ae60; }
.badge-fail { background: #fadbd8; color: #c0392b; }
.badge-warn { background: #fdebd0; color: #d35400; }
.badge-info { background: #d6eaf8; color: #2980b9; }
.empty-state { text-align: center; padding: 40px; color: #95a5a6; }
.empty-state svg { width: 48px; height: 48px; margin-bottom: 16px; opacity: 0.5; }
.code { font-family: Consolas, monospace; font-size: 12px; background: #f8f9fa; padding: 2px 6px; border-radius: 3px; }
.footer { text-align: center; padding: 20px; color: #95a5a6; font-size: 12px; }
</style></head><body>
<div class='header'>
    <h1>Windows Hardening Report</h1>
    <div class='meta'>
        <strong>$hostName</strong> | $os | Domain: $(if ($Report.IsDomainJoined) { 'Joined' } else { 'Standalone' }) | Generated: $timestamp
    </div>
</div>
<div class='container'>
"@

    # Executive Summary
    $html += @"
    <div class='section'>
        <div class='section-header'><h2>Executive Summary</h2></div>
        <div class='section-body'>
            <div class='summary-grid'>
                <div class='summary-card'><div class='label'>Total Gaps Identified</div><div class='value'>$($exec.TotalGaps)</div></div>
                <div class='summary-card success'><div class='label'>Gaps Applied</div><div class='value'>$($exec.GapsApplied)</div></div>
                <div class='summary-card danger'><div class='label'>Gaps Failed</div><div class='value'>$($exec.GapsFailed)</div></div>
                <div class='summary-card success'><div class='label'>Gaps Verified</div><div class='value'>$($exec.GapsVerified)</div></div>
                <div class='summary-card danger'><div class='label'>Gaps Unverified</div><div class='value'>$($exec.GapsUnverified)</div></div>
                <div class='summary-card warning'><div class='label'>Conflicts Detected</div><div class='value'>$($exec.ConflictsDetected)</div></div>
                <div class='summary-card'><div class='label'>Critical Services Running</div><div class='value'>$($exec.ServicesRunning)/$($exec.CriticalServices)</div></div>
            </div>
        </div>
    </div>
"@

    # Inventory Section
    if ($Report.Sections.Inventory) {
        $inv = $Report.Sections.Inventory
        $html += @"
    <div class='section'>
        <div class='section-header'><h2>System Inventory</h2></div>
        <div class='section-body'>
            <table><thead><tr><th>Property</th><th>Value</th></thead><tbody>
                <tr><td>OS</td><td><span class='code'>$($inv.OS.Caption) $($inv.OS.Version)</span></td></tr>
                <tr><td>Build</td><td><span class='code'>$($inv.OS.BuildNumber)</span></td></tr>
                <tr><td>Manufacturer/Model</td><td>$($inv.OS.Manufacturer) $($inv.OS.Model)</td></tr>
                <tr><td>Memory</td><td>$([math]::Round($inv.OS.TotalMemoryGB, 1)) GB</td></tr>
                <tr><td>Domain Joined</td><td>$($inv.IsDomainJoined)</td></tr>
                <tr><td>Hotfixes Installed</td><td>$($inv.HotfixCount)</td></tr>
                <tr><td>Software Packages</td><td>$($inv.SoftwareCount)</td></tr>
                <tr><td>Services (Total/Running)</td><td>$($inv.ServiceCount) / $($inv.Services | Where-Object { $_.State -eq 'Running' }).Count</td></tr>
                <tr><td>Local Users (Enabled/Total)</td><td>$($inv.LocalUsers | Where-Object { $_.Enabled }).Count / $($inv.LocalUsers.Count)</td></tr>
            </tbody></table>
        </div>
    </div>
"@
    }

    # Security Audit Section
    if ($Report.Sections.Audit) {
        $audit = $Report.Sections.Audit
        $html += @"
    <div class='section'>
        <div class='section-header'><h2>Security Audit (Pre-Hardening)</h2></div>
        <div class='section-body'>
            <h3 style='margin-top:0'>Account Policies</h3>
            <table><thead><tr><th>Policy</th><th>Value</th></tr></thead><tbody>
"@
        if ($audit.AccountPolicies) {
            $lp = $audit.AccountPolicies.LockoutPolicy
            $html += "<tr><td>Lockout Threshold</td><td><span class='code'>$($lp.LockoutThreshold)</span></td></tr>"
            $html += "<tr><td>Lockout Duration</td><td><span class='code'>$($lp.LockoutDuration)</span></td></tr>"
            $html += "<tr><td>Reset Lockout Count</td><td><span class='code'>$($lp.ResetLockoutCount)</span></td></tr>"
        }
        $html += @"
            </tbody></table>
            <h3>UAC Settings</h3>
            <table><thead><tr><th>Setting</th><th>Value</th></tr></thead><tbody>
"@
        if ($audit.UAC) {
            foreach ($prop in $audit.UAC.PSObject.Properties) {
                if ($prop.Name -in @('IsReadOnly','Keys','Values','Count','SyncRoot','IsFixedSize','IsSynchronized')) { continue }
                $val = $prop.Value
                $html += "<tr><td>$($prop.Name)</td><td><span class='code'>$val</span></td></tr>"
            }
        }
        $html += @"
            </tbody></table>
            <h3>Firewall</h3>
            <p>Enabled Rules: $($audit.FirewallRuleCount)</p>
            <h3>Windows Defender</h3>
            <table><thead><tr><th>Feature</th><th>Status</th></tr></thead><tbody>
"@
        if ($audit.Defender) {
            foreach ($prop in $audit.Defender.PSObject.Properties) {
                if ($prop.Name -in @('IsReadOnly','Keys','Values','Count','SyncRoot','IsFixedSize','IsSynchronized')) { continue }
                $css = if ($prop.Value -eq $true) { 'badge-pass' } elseif ($prop.Value -eq $false) { 'badge-fail' } else { 'badge-info' }
                $html += "<tr><td>$($prop.Name)</td><td><span class='badge $css'>$($prop.Value)</span></td></tr>"
            }
        }
        $html += "</tbody></table></div></div>"
    }

    # Analysis/Gaps Section
    if ($Report.Sections.Analysis -and $Report.Sections.Analysis.Gaps) {
        $gaps = $Report.Sections.Analysis.Gaps
        $html += @"
    <div class='section'>
        <div class='section-header'><h2>Gap Analysis (vs. Microsoft Baseline)</h2></div>
        <div class='section-body'>
            <table><thead><tr><th>Severity</th><th>Setting</th><th>Current Value</th><th>Baseline Value</th><th>Baseline Source</th></tr></thead><tbody>
"@
        foreach ($gap in $gaps) {
            $badgeClass = "badge-$($gap.Severity.ToLower())"
            $html += "<tr><td><span class='badge $badgeClass'>$($gap.Severity)</span></td><td><span class='code'>$($gap.Setting)</span></td><td>$($gap.Current)</td><td>$($gap.Baseline)</td><td>$($gap.BaselineGPO)</td></tr>"
        }
        $html += "</tbody></table></div></div>"
    }

    # Conflicts Section
    if ($Report.Sections.Analysis -and $Report.Sections.Analysis.Conflicts -and $Report.Sections.Analysis.Conflicts.Count -gt 0) {
        $conflicts = $Report.Sections.Analysis.Conflicts
        $html += @"
    <div class='section'>
        <div class='section-header'><h2>Application Compatibility Conflicts</h2></div>
        <div class='section-body'>
            <table><thead><tr><th>Setting</th><th>Conflicting Application</th><th>Note</th><th>Risk</th></tr></thead><tbody>
"@
        foreach ($c in $conflicts) {
            $html += "<tr><td><span class='code'>$($c.Setting)</span></td><td>$($c.ConflictingApp)</td><td>$($c.Note)</td><td><span class='badge badge-high'>$($c.Risk)</span></td></tr>"
        }
        $html += "</tbody></table></div></div>"
    }

    # Hardening Applied Section
    if ($Report.Sections.Hardening -and $Report.Sections.Hardening.Applied) {
        $applied = $Report.Sections.Hardening.Applied
        $html += @"
    <div class='section'>
        <div class='section-header'><h2>Hardening Changes Applied</h2></div>
        <div class='section-body'>
            <table><thead><tr><th>Setting</th><th>Target Value</th><th>Previous Value</th><th>Method</th><th>Time</th></tr></thead><tbody>
"@
        foreach ($a in $applied) {
            $html += "<tr><td><span class='code'>$($a.Setting)</span></td><td>$($a.TargetValue)</td><td>$($a.PreviousValue)</td><td>$($a.Method)</td><td>$($a.Timestamp)</td></tr>"
        }
        $html += "</tbody></table>"
        if ($Report.Sections.Hardening.Failed -and $Report.Sections.Hardening.Failed.Count -gt 0) {
            $html += "<h3 style='margin-top:24px; color:#c0392b'>Failed Changes</h3><table><thead><tr><th>Setting</th><th>Target</th><th>Error</th></tr></thead><tbody>"
            foreach ($f in $Report.Sections.Hardening.Failed) {
                $html += "<tr><td><span class='code'>$($f.Setting)</span></td><td>$($f.TargetValue)</td><td style='color:#c0392b'>$($f.Error)</td></tr>"
            }
            $html += "</tbody></table>"
        }
        $html += "</div></div>"
    }

    # Verification Section
    if ($Report.Sections.Verification -and $Report.Sections.Verification.Checks) {
        $checks = $Report.Sections.Verification.Checks
        $html += @"
    <div class='section'>
        <div class='section-header'><h2>Verification Results</h2></div>
        <div class='section-body'>
            <table><thead><tr><th>Check</th><th>Target</th><th>Actual</th><th>Method</th><th>Status</th></tr></thead><tbody>
"@
        foreach ($c in $checks) {
            $badgeClass = "badge-$($c.Status.ToLower())"
            $html += "<tr><td><span class='code'>$($c.Setting)</span></td><td>$($c.TargetValue)</td><td>$($c.ActualValue)</td><td>$($c.Method)</td><td><span class='badge $badgeClass'>$($c.Status)</span></td></tr>"
        }
        $html += "</tbody></table></div></div>"
    }

    $html += @"
    <div class='footer'>
        Generated by Windows Hardening Kit | $timestamp | $hostName
    </div>
</div>
</body></html>
"@

    return $html
}

# Main execution logic
$config = Get-Config
$os = Get-OSProfile

$reportDir = New-TimestampedFolder -BasePath (Get-OutputPath 'INFORMES') -Prefix 'Informe'
Write-Log -Level Info -Module '07-Informe' -Message "Generating report to $reportDir"

$report = @{
    Timestamp     = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ'
    Hostname      = $env:COMPUTERNAME
    OSProfile     = $os.ProfileName
    IsDomainJoined = $os.IsDomainJoined
    Sections      = @{}
}

try {
    # 1. Collect all data sources
    $dataSources = @{
        Inventory    = (Get-ChildItem (Get-OutputPath 'AUDITORIAS') -Directory -Filter 'Inventario*' | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
        Audit        = (Get-ChildItem (Get-OutputPath 'AUDITORIAS') -Directory -Filter 'Auditoria*' | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
        PostAudit    = (Get-ChildItem (Get-OutputPath 'AUDITORIAS') -Directory -Filter 'PostHardening*' | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
        Analysis     = (Get-ChildItem (Get-OutputPath 'ANALISIS') -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
        Hardening    = (Get-ChildItem (Get-OutputPath 'CAMBIOS') -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
        Verification = (Get-ChildItem (Get-OutputPath 'VERIFICACIONES') -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
    }

    # 2. Load each section
    foreach ($key in $dataSources.Keys) {
        $dir = $dataSources[$key]
        if ($dir) {
            $jsonFile = Join-Path $dir.FullName "$($key.ToLower()).json"
            if ($key -eq 'Inventory') { $jsonFile = Join-Path $dir.FullName 'inventario.json' }
            elseif ($key -eq 'Audit') { $jsonFile = Join-Path $dir.FullName 'auditoria.json' }
            elseif ($key -eq 'PostAudit') { $jsonFile = Join-Path $dir.FullName 'auditoria.json' }
            elseif ($key -eq 'Analysis') { $jsonFile = Join-Path $dir.FullName 'analisis.json' }
            elseif ($key -eq 'Hardening') { $jsonFile = Join-Path $dir.FullName 'changes.log' }
            elseif ($key -eq 'Verification') { $jsonFile = Join-Path $dir.FullName 'verificacion.json' }

            if (Test-Path $jsonFile) {
                try {
                    $content = Get-Content $jsonFile -Raw | ConvertFrom-Json
                    $report.Sections.$key = $content
                    Write-Log -Level Info -Module '07-Informe' -Message "Loaded $key from $jsonFile"
                } catch {
                    $report.Sections.$key = @{ Error = "Failed to parse: $($_.Exception.Message)" }
                    Write-Log -Level Warn -Module '07-Informe' -Message "Failed to load ${key}: $($_.Exception.Message)"
                }
            }
        }
    }

    # 3. Generate Executive Summary
    $execSummary = @{
        TotalGaps         = 0
        GapsApplied       = 0
        GapsFailed        = 0
        GapsVerified      = 0
        GapsUnverified    = 0
        ConflictsDetected = 0
        CriticalServices  = 0
        ServicesRunning   = 0
    }

    if ($report.Sections.Analysis) {
        $execSummary.TotalGaps = ($report.Sections.Analysis.Gaps | Measure-Object).Count
        $execSummary.ConflictsDetected = ($report.Sections.Analysis.Conflicts | Measure-Object).Count
    }

    if ($report.Sections.Hardening) {
        $execSummary.GapsApplied = ($report.Sections.Hardening.Applied | Measure-Object).Count
        $execSummary.GapsFailed = ($report.Sections.Hardening.Failed | Measure-Object).Count
    }

    if ($report.Sections.Verification) {
        $execSummary.GapsVerified = $report.Sections.Verification.Summary.Passed
        $execSummary.GapsUnverified = $report.Sections.Verification.Summary.Failed
        $svcChecks = $report.Sections.Verification.Checks | Where-Object { $_.Setting -like 'Service_*' }
        $execSummary.CriticalServices = $svcChecks.Count
        $execSummary.ServicesRunning = ($svcChecks | Where-Object { $_.Verified }).Count
    }

    $report.ExecutiveSummary = $execSummary

    # 4. Save master JSON
    $masterJson = Join-Path $reportDir 'report.json'
    $report | ConvertTo-Json -Depth 3 | Out-File -FilePath $masterJson -Encoding UTF8
    Write-Log -Level Info -Module '07-Informe' -Message "Master JSON saved to $masterJson"

    # 5. Generate CSV Reports
    # Gaps CSV
    if ($report.Sections.Analysis -and $report.Sections.Analysis.Gaps) {
        $gapsCsv = Join-Path $reportDir 'gaps-summary.csv'
        $report.Sections.Analysis.Gaps | Select-Object Severity, Setting, Current, Baseline, BaselineGPO | Export-Csv -Path $gapsCsv -NoTypeInformation -Encoding UTF8
    }

    # Applied Changes CSV
    if ($report.Sections.Hardening -and $report.Sections.Hardening.Applied) {
        $appliedCsv = Join-Path $reportDir 'changes-applied.csv'
        $report.Sections.Hardening.Applied | Select-Object Setting, TargetValue, PreviousValue, Method, Timestamp | Export-Csv -Path $appliedCsv -NoTypeInformation -Encoding UTF8
    }

    # Verification CSV
    if ($report.Sections.Verification -and $report.Sections.Verification.Checks) {
        $verifyCsv = Join-Path $reportDir 'verification-results.csv'
        $report.Sections.Verification.Checks | Select-Object Setting, TargetValue, ActualValue, Method, Verified, Status | Export-Csv -Path $verifyCsv -NoTypeInformation -Encoding UTF8
    }

    # Software Inventory CSV
    if ($report.Sections.Inventory -and $report.Sections.Inventory.Software) {
        $swCsv = Join-Path $reportDir 'software-inventory.csv'
        $report.Sections.Inventory.Software | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate | Export-Csv -Path $swCsv -NoTypeInformation -Encoding UTF8
    }

    # 6. Generate Comprehensive HTML Report
    $htmlFile = Join-Path $reportDir 'report.html'
    $html = Generate-FullHTMLReport -Report $report -DataSources $dataSources
    $html | Out-File -FilePath $htmlFile -Encoding UTF8
    Write-Log -Level Info -Module '07-Informe' -Message "HTML report saved to $htmlFile"

    # 7. Update History
    $historyFile = Join-Path (Get-OutputPath 'INFORMES') 'history.json'
    $history = @()
    if (Test-Path $historyFile) {
        $history = Get-Content $historyFile -Raw | ConvertFrom-Json
        if (-not $history) { $history = @() }
    }

    $historyEntry = @{
        Timestamp    = $report.Timestamp
        Hostname     = $report.Hostname
        Profile      = $report.OSProfile
        DomainJoined = $report.IsDomainJoined
        Action       = 'Full Hardening Cycle'
        Status       = if ($execSummary.GapsFailed -eq 0 -and $execSummary.GapsUnverified -eq 0) { 'Success' } elseif ($execSummary.GapsFailed -gt 0) { 'Partial' } else { 'Completed with Issues' }
        GapsTotal    = $execSummary.TotalGaps
        GapsApplied  = $execSummary.GapsApplied
        GapsVerified = $execSummary.GapsVerified
        ReportPath   = $reportDir
    }
    $history += $historyEntry

    # Retention
    $retentionDays = $config.HistoryRetention
    $cutoff = (Get-Date).AddDays(-$retentionDays)
    $history = $history | Where-Object { [datetime]$_.Timestamp -gt $cutoff }

    $history | ConvertTo-Json -Depth 3 | Out-File -FilePath $historyFile -Encoding UTF8
    Write-Log -Level Info -Module '07-Informe' -Message "History updated ($($history.Count) entries retained)"

    # 8. Display Summary
    Write-Host "" -ForegroundColor White
    Write-Host "Report Generation Complete!" -ForegroundColor Green
    Write-Host "" -ForegroundColor White
    Write-Host "Executive Summary:" -ForegroundColor Cyan
    Write-Host "  Total Gaps Identified:   $($execSummary.TotalGaps)" -ForegroundColor White
    Write-Host "  Gaps Applied:            $($execSummary.GapsApplied)" -ForegroundColor Green
    Write-Host "  Gaps Failed:             $($execSummary.GapsFailed)" -ForegroundColor Red
    Write-Host "  Gaps Verified (Pass):    $($execSummary.GapsVerified)" -ForegroundColor Green
    Write-Host "  Gaps Unverified (Fail):  $($execSummary.GapsUnverified)" -ForegroundColor Red
    Write-Host "  Conflicts Detected:      $($execSummary.ConflictsDetected)" -ForegroundColor Yellow
    Write-Host "  Critical Services:       $($execSummary.ServicesRunning)/$($execSummary.CriticalServices) Running" -ForegroundColor White
    Write-Host "" -ForegroundColor White
    Write-Host "Reports Generated:" -ForegroundColor Cyan
    Write-Host "  HTML:     $htmlFile" -ForegroundColor White
    Write-Host "  JSON:     $masterJson" -ForegroundColor White
    Write-Host "  History:  $historyFile ($($history.Count) entries)" -ForegroundColor White

} catch {
    Write-Log -Level Error -Module '07-Informe' -Message "Report generation failed: $($_.Exception.Message)" -Exception $_.Exception
    Write-Host "ERROR: Report generation failed - $($_.Exception.Message)" -ForegroundColor Red
}

Read-Host "Press Enter to continue"