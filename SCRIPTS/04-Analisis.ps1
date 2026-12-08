#requires -Version 5.1
<#
.SYNOPSIS
    Analyze security gaps using Policy Analyzer and Microsoft Security Baselines
#>

$script:ModuleRoot = Split-Path $PSScriptRoot
Import-Module (Join-Path $script:ModuleRoot 'common.psm1') -Force

$config = Get-Config
$os = Get-OSProfile

$analysisDir = New-TimestampedFolder -BasePath (Get-OutputPath 'ANALISIS') -Prefix 'Analisis'
Write-Log -Level Info -Module '04-Analisis' -Message "Starting analysis to $analysisDir"

$analysis = @{
    Timestamp     = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ'
    Hostname      = $env:COMPUTERNAME
    OSProfile     = $os.ProfileName
    IsDomainJoined = $os.IsDomainJoined
    BaselineUsed  = $null
    Gaps          = @()
    Conflicts     = @()
    Recommendations = @()
}

try {
    # 1. Determine baseline to use
    Write-Log -Level Info -Module '04-Analisis' -Message 'Selecting baseline...'
    $baselinePath = $null
    $baselineName = ''

    if ($config.BaselineProfile -ne 'Auto') {
        $baselinePath = Get-BaselinePath -ProfileName $config.BaselineProfile
        $baselineName = $config.BaselineProfile
    } else {
        $baselinePath = Get-BaselinePath
        $baselineName = $os.ProfileName
    }

    if (-not $baselinePath -or -not (Test-Path $baselinePath)) {
        $available = Get-AvailableBaselines
        if ($available.Count -gt 0) {
            Write-Host "Available baselines:" -ForegroundColor Yellow
            for ($i=0; $i -lt $available.Count; $i++) {
                Write-Host "  $($i+1). $($available[$i].Name) ($($available[$i].Source))" -ForegroundColor White
            }
            $choice = Read-Host "Select baseline (number)"
            if ($choice -match '^\d+$' -and [int]$choice -ge 1 -and [int]$choice -le $available.Count) {
                $baselinePath = $available[[int]$choice - 1].Path
                $baselineName = $available[[int]$choice - 1].Name
            }
        }
    }

    if (-not $baselinePath -or -not (Test-Path $baselinePath)) {
        throw "No baseline found for profile '$baselineName'. Populate SCT\BASELINES\$baselineName\ or configure SCT path."
    }

    $analysis.BaselineUsed = $baselineName
    $analysis.BaselinePath = $baselinePath
    Write-Log -Level Info -Module '04-Analisis' -Message "Using baseline: $baselineName from $baselinePath"

    # 2. Get current GPO backup for comparison
    Write-Log -Level Info -Module '04-Analisis' -Message 'Backing up current GPO for comparison...'
    $currentGPO = Join-Path $analysisDir 'CurrentGPO'
    New-Item -Path $currentGPO -ItemType Directory -Force | Out-Null
    Invoke-LGPO -Action Backup -GPOPath $currentGPO
    $analysis.CurrentGPOPath = $currentGPO

    # 3. Find baseline GPO files
    $baselineGPOs = Get-ChildItem -Path $baselinePath -Recurse -Filter '*.pol' -ErrorAction SilentlyContinue
    if (-not $baselineGPOs) {
        $baselineGPOs = Get-ChildItem -Path $baselinePath -Recurse -Filter '*.inf' -ErrorAction SilentlyContinue
    }
    if (-not $baselineGPOs) {
        throw "No baseline GPO files (.pol or .inf) found in $baselinePath"
    }

    Write-Host "Found $($baselineGPOs.Count) baseline GPO file(s)" -ForegroundColor White
    foreach ($gpo in $baselineGPOs) {
        Write-Host "  $($gpo.FullName)" -ForegroundColor Gray
    }

    # 4. Run Policy Analyzer for each baseline GPO
    $allGaps = @()
    $allConflicts = @()

    foreach ($baselineGPO in $baselineGPOs) {
        Write-Log -Level Info -Module '04-Analisis' -Message "Analyzing against $($baselineGPO.Name)..."
        try {
            $diffFile = Invoke-PolicyAnalyzer -CurrentGPO $currentGPO -BaselineGPO $baselineGPO.FullName -OutputPath $analysisDir -Format 'Excel'
            $analysis.PolicyDiffFiles += $diffFile

            # Also get CSV for parsing
            $csvFile = Invoke-PolicyAnalyzer -CurrentGPO $currentGPO -BaselineGPO $baselineGPO.FullName -OutputPath $analysisDir -Format 'CSV'

            # Parse CSV for gaps
            if (Test-Path $csvFile) {
                $diffData = Import-Csv $csvFile
                foreach ($row in $diffData) {
                    # Policy Analyzer CSV columns: Setting, Current, Baseline, Match
                    if ($row.Match -eq 'False' -or $row.Match -eq 'No') {
                        $gap = @{
                            Setting     = $row.Setting
                            Current     = $row.Current
                            Baseline    = $row.Baseline
                            BaselineGPO = $baselineGPO.Name
                            Severity    = 'Medium'
                        }

                        # Classify severity
                        $settingLower = $row.Setting.ToLower()
                        if ($settingLower -match 'password|lockout|audit|admin|uac|firewall|defender|bitlocker|smb1') {
                            $gap.Severity = 'High'
                        } elseif ($settingLower -match 'privilege|right|assignment|service|driver') {
                            $gap.Severity = 'Medium'
                        } else {
                            $gap.Severity = 'Low'
                        }

                        $allGaps += $gap
                    }
                }
            }
        } catch {
            Write-Log -Level Warn -Module '04-Analisis' -Message "Policy Analyzer failed for $($baselineGPO.Name): $($_.Exception.Message)"
            $analysis.Errors += "Policy Analyzer: $($_.Exception.Message)"
        }
    }

    # 5. Deduplicate gaps
    $uniqueGaps = $allGaps | Group-Object Setting | ForEach-Object { $_.Group | Select-Object -First 1 }
    $analysis.Gaps = $uniqueGaps

    # 6. Check for application compatibility conflicts (basic heuristics)
    Write-Log -Level Info -Module '04-Analisis' -Message 'Checking for potential conflicts...'
    $installedApps = Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*,
                                       HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* `
        | Where-Object { $_.DisplayName } | Select-Object -ExpandProperty DisplayName

    $conflictRules = @(
        @{ Setting = 'UserAccountControl'; Apps = @('*SQL Server*', '*Exchange*', '*SharePoint*', '*Citrix*', '*VMware*'); Note = 'UAC changes may break legacy apps' }
        @{ Setting = 'NetworkAccessSharingSecurityModel'; Apps = @('*SQL Server*', '*legacy*'); Note = 'Classic sharing model required by some apps' }
        @{ Setting = 'SMB1'; Apps = @('*XP*', '*2003*', '*legacy scanner*', '*old MFD*'); Note = 'SMB1 required by legacy devices' }
        @{ Setting = 'TLS1.0'; Apps = @('*IE*', '*old Java*', '*legacy web app*'); Note = 'TLS 1.0 required by legacy apps' }
        @{ Setting = 'CredentialGuard'; Apps = @('*VirtualBox*', '*VMware Workstation*', '*Android Emulator*'); Note = 'Credential Guard conflicts with some hypervisors' }
    )

    foreach ($rule in $conflictRules) {
        $matchingGaps = $uniqueGaps | Where-Object { $_.Setting -like "*$($rule.Setting)*" }
        if ($matchingGaps) {
            $matchingApps = $installedApps | Where-Object { $app = $_; $rule.Apps | Where-Object { $app -like $_ } }
            if ($matchingApps) {
                foreach ($gap in $matchingGaps) {
                    foreach ($app in $matchingApps) {
                        $allConflicts += @{
                            Setting      = $gap.Setting
                            Baseline     = $gap.Baseline
                            Current      = $gap.Current
                            ConflictingApp = $app
                            Note         = $rule.Note
                            Risk         = 'High'
                        }
                    }
                }
            }
        }
    }

    $analysis.Conflicts = $allConflicts

    # 7. Generate Recommendations
    Write-Log -Level Info -Module '04-Analisis' -Message 'Generating recommendations...'
    $highGaps = $uniqueGaps | Where-Object { $_.Severity -eq 'High' }
    $mediumGaps = $uniqueGaps | Where-Object { $_.Severity -eq 'Medium' }
    $lowGaps = $uniqueGaps | Where-Object { $_.Severity -eq 'Low' }

    $analysis.Recommendations += @{ Priority = 'Immediate'; Count = $highGaps.Count; Action = 'Review and apply High severity gaps first (password, lockout, audit, UAC, firewall, Defender, BitLocker)' }
    $analysis.Recommendations += @{ Priority = 'Short-term'; Count = $mediumGaps.Count; Action = 'Review Medium severity gaps (privileges, services, drivers) considering app compatibility' }
    $analysis.Recommendations += @{ Priority = 'Long-term'; Count = $lowGaps.Count; Action = 'Review Low severity gaps during maintenance window' }

    if ($allConflicts.Count -gt 0) {
        $analysis.Recommendations += @{ Priority = 'Compatibility'; Count = $allConflicts.Count; Action = 'Conflicts detected - test in staging before applying affected settings' }
    }

    # 8. Special handling for Server 2012
    if ($os.ProfileName -like 'Server2012*') {
        Write-Log -Level Warn -Module '04-Analisis' -Message 'Server 2012 detected - Audit Only mode'
        $analysis.Server2012Mode = $true
        $analysis.Recommendations += @{ Priority = 'Server2012'; Count = 1; Action = 'No official Microsoft baseline for Server 2012/2012R2. Use custom audit-only profile. Do not auto-apply Server 2016+ baselines.' }
    }

    # 9. Save Analysis Results
    $jsonFile = Join-Path $analysisDir 'analisis.json'
    $analysis | ConvertTo-Json -Depth 3 | Out-File -FilePath $jsonFile -Encoding UTF8
    Write-Log -Level Info -Module '04-Analisis' -Message "Analysis JSON saved to $jsonFile"

    # 10. Generate Gap Report CSV
    $gapCsv = Join-Path $analysisDir 'gaps-report.csv'
    $uniqueGaps | Select-Object Severity, Setting, Current, Baseline, BaselineGPO | Export-Csv -Path $gapCsv -NoTypeInformation -Encoding UTF8
    Write-Log -Level Info -Module '04-Analisis' -Message "Gap CSV saved to $gapCsv"

    # 11. Generate Conflict Report CSV
    if ($allConflicts.Count -gt 0) {
        $conflictCsv = Join-Path $analysisDir 'conflicts-report.csv'
        $allConflicts | Select-Object Setting, Baseline, Current, ConflictingApp, Note, Risk | Export-Csv -Path $conflictCsv -NoTypeInformation -Encoding UTF8
        Write-Log -Level Info -Module '04-Analisis' -Message "Conflict CSV saved to $conflictCsv"
    }

    # 12. Display Summary
    Write-Host "" -ForegroundColor White
    Write-Host "Analysis Complete!" -ForegroundColor Green
    Write-Host "Baseline Used: $baselineName" -ForegroundColor White
    Write-Host "Gaps Found: $($uniqueGaps.Count) (High: $($highGaps.Count), Medium: $($mediumGaps.Count), Low: $($lowGaps.Count))" -ForegroundColor White
    if ($allConflicts.Count -gt 0) {
        Write-Host "Conflicts Detected: $($allConflicts.Count)" -ForegroundColor Yellow
    }
    Write-Host "" -ForegroundColor White
    Write-Host "Reports:" -ForegroundColor Cyan
    Write-Host "  JSON:  $jsonFile" -ForegroundColor White
    Write-Host "  Gaps:  $gapCsv" -ForegroundColor White
    if ($allConflicts.Count -gt 0) {
        Write-Host "  Conflicts: $conflictCsv" -ForegroundColor White
    }
    Write-Host "  Diffs: $($analysis.PolicyDiffFiles.Count) Excel file(s) in $analysisDir" -ForegroundColor White

    # Show top 10 high severity gaps
    if ($highGaps.Count -gt 0) {
        Write-Host "" -ForegroundColor White
        Write-Host "Top High-Severity Gaps:" -ForegroundColor Red
        $highGaps | Select-Object -First 10 | ForEach-Object {
            Write-Host "  [$($_.Severity)] $($_.Setting) | Current: $($_.Current) | Baseline: $($_.Baseline)" -ForegroundColor White
        }
    }

} catch {
    Write-Log -Level Error -Module '04-Analisis' -Message "Analysis failed: $($_.Exception.Message)" -Exception $_.Exception
    Write-Host "ERROR: Analysis failed - $($_.Exception.Message)" -ForegroundColor Red
}

Get-Process -Name "PolicyAnalyzer" -ErrorAction SilentlyContinue | Stop-Process -Force

Read-Host "Press Enter to continue"
