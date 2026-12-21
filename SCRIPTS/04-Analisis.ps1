#requires -Version 5.1
<#
.SYNOPSIS
    Analyze security gaps using LGPO.exe and Microsoft Security Baselines
.DESCRIPTION
    Exports current local GPO via LGPO.exe /b, parses GptTmpl.inf, audit.csv
    and Registry.pol from both current config and baseline, and compares them
    programatically to generate a gap analysis report.
#>

$script:ModuleRoot = Split-Path $PSScriptRoot
Import-Module (Join-Path $script:ModuleRoot 'common.psm1') -Force

function Classify-GapSeverity {
    param(
        [Parameter(Mandatory)][string]$SettingName
    )
    $settingLower = $settingName.ToLower()
    if ($settingLower -match 'password|lockout|audit|admin|uac|firewall|defender|bitlocker') {
        return 'High'
    } elseif ($settingLower -match 'privilege|right|assignment|service|driver') {
        return 'Medium'
    } else {
        return 'Low'
    }
}

$ErrorActionPreference = 'Stop'

$config = Get-Config
$os = Get-OSProfile

$analysisDir = New-TimestampedFolder -BasePath (Get-OutputPath 'ANALISIS') -Prefix 'Analisis'
Write-Log -Level Info -Module '04-Analisis' -Message "Starting analysis to $analysisDir"

$analysis = @{
    Timestamp        = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ'
    Hostname         = $env:COMPUTERNAME
    OSProfile        = $os.ProfileName
    IsDomainJoined   = $os.IsDomainJoined
    BaselineUsed     = $null
    BaselinePath     = $null
    Gaps             = @()
    Conflicts        = @()
    Recommendations  = @()
    CurrentGPOPath   = $null
    PolicyDiffFiles  = @()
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

    # 1b. Validate baseline structure: locate GptTmpl.inf, Registry.pol, audit.csv inside {GUID} folders
    # Apply role filtering: exclude Domain Controller GPOs on non-DC machines, and vice versa
    $baselineGuidFolders = Find-BaselineGuidFolders -BaselinePath $baselinePath -ApplyRoleFilter
    $applicableGuidFolders = $baselineGuidFolders | Where-Object { -not $_.Excluded }

    if ($applicableGuidFolders.Count -eq 0) {
        $excludedCount = ($baselineGuidFolders | Where-Object { $_.Excluded }).Count
        $detail = 'No applicable {GUID} folders found under: ' + $baselinePath
        if ($excludedCount -gt 0) {
            $detail += ' (' + $excludedCount + ' folder(s) excluded by role filter)'
        }
        throw $detail + '. Place the Microsoft Security Compliance Toolkit baseline for ' + $baselineName + ' in this folder.'
    }

    $applicableGuidFolders = Get-BaselineApplicableGuidFolders -BaselinePath $baselinePath -ApplyRoleFilter
    if ($applicableGuidFolders.Count -eq 0) {
        $excludedCount = ($baselineGuidFolders | Where-Object { $_.Excluded }).Count
        $detail = 'No applicable {GUID} folders found under: ' + $baselinePath
        if ($excludedCount -gt 0) {
            $detail += ' (' + $excludedCount + ' folder(s) excluded by role filter)'
        }
        throw $detail + '. Place the Microsoft Security Compliance Toolkit baseline for ' + $baselineName + ' in this folder.'
    }

    # Validar que al menos una carpeta aplicable tenga GptTmpl.inf
    $hasGptTmpl = $false
    foreach ($gf in $applicableGuidFolders) {
        if ($gf.HasGptTmpl) { $hasGptTmpl = $true; break }
    }
    if (-not $hasGptTmpl) {
        throw "Baseline missing required file GptTmpl.inf in any {GUID} folder under: $baselinePath. Place the Microsoft Security Compliance Toolkit baseline for $baselineName in this folder."
    }

    # Parsear settings de TODAS las carpetas {GUID} aplicables (no solo la primaria)
    $allBaselineSettings = @{}
    $baselineGuidFolder = $null
    foreach ($guidFolder in $applicableGuidFolders) {
        $folderFiles = Get-BaselineFilePaths -BaselinePath $baselinePath -GuidFolderPath $guidFolder.Path -ApplyRoleFilter
        if (-not $folderFiles) { continue }

        # Marcar la primera carpeta con GptTmpl.inf como primaria (referencia)
        if (-not $baselineGuidFolder -and $guidFolder.HasGptTmpl) {
            $baselineGuidFolder = $guidFolder.Path
        }

        # Parse GptTmpl.inf de esta carpeta {GUID}
        if ($folderFiles.GptTmplInf -and (Test-Path $folderFiles.GptTmplInf)) {
            $infSettings = Parse-LGPOInf -InfPath $folderFiles.GptTmplInf
            foreach ($k in $infSettings.Keys) {
                if (-not $allBaselineSettings.ContainsKey($k)) {
                    $allBaselineSettings[$k] = $infSettings[$k]
                }
            }
        }

        # Parse Machine\registry.pol de esta carpeta {GUID}
        if ($folderFiles.MachineRegistryPol -and (Test-Path $folderFiles.MachineRegistryPol)) {
            $polSettings = Parse-LGPOPol -PolPath $folderFiles.MachineRegistryPol -Machine
            foreach ($k in $polSettings.Keys) {
                if (-not $allBaselineSettings.ContainsKey($k)) {
                    $allBaselineSettings[$k] = $polSettings[$k]
                }
            }
        }

        # Parse User\registry.pol de esta carpeta {GUID}
        if ($folderFiles.UserRegistryPol -and (Test-Path $folderFiles.UserRegistryPol)) {
            $polSettings = Parse-LGPOPol -PolPath $folderFiles.UserRegistryPol -User
            foreach ($k in $polSettings.Keys) {
                if (-not $allBaselineSettings.ContainsKey($k)) {
                    $allBaselineSettings[$k] = $polSettings[$k]
                }
            }
        }

        # Parse audit.csv de esta carpeta {GUID}
        if ($folderFiles.AuditCsv -and (Test-Path $folderFiles.AuditCsv)) {
            $auditSettings = Parse-LGPOAudit -CsvPath $folderFiles.AuditCsv
            foreach ($k in $auditSettings.Keys) {
                if (-not $allBaselineSettings.ContainsKey($k)) {
                    $allBaselineSettings[$k] = $auditSettings[$k]
                }
            }
        }
    }

    $null = $allBaselineSettings

    $analysis.BaselineUsed = $baselineName
    $analysis.BaselinePath = $baselinePath
    $analysis.BaselineGuidFolder = $baselineGuidFolder
    $analysis.BaselineGuidFolders = $applicableGuidFolders
    $analysis.ComputerRole = (Get-BaselineComputerRole)
    Write-Log -Level Info -Module '04-Analisis' -Message "Using baseline: $baselineName from $baselinePath"
    Write-Log -Level Info -Module '04-Analisis' -Message "Computer role: $($analysis.ComputerRole)"
    Write-Log -Level Info -Module '04-Analisis' -Message "Primary GUID folder: $baselineGuidFolder"
    Write-Log -Level Info -Module '04-Analisis' -Message "Applicable {GUID} folders: $($applicableGuidFolders.Count)"

    # Log excluded folders
    $excludedFolders = $baselineGuidFolders | Where-Object { $_.Excluded }
    foreach ($ef in $excludedFolders) {
        Write-Log -Level Info -Module '04-Analisis' -Message "Excluded GUID folder: $($ef.Name) - $($ef.ExcludeReason)"
    }

    # 2. Export current GPO via LGPO.exe /b
    Write-Log -Level Info -Module '04-Analisis' -Message 'Exporting current GPO via LGPO.exe /b...'
    $currentGPO = Join-Path $analysisDir 'CurrentGPO'
    New-Item -Path $currentGPO -ItemType Directory -Force | Out-Null
    Invoke-LGPO -Action Backup -GPOPath $currentGPO
    $analysis.CurrentGPOPath = $currentGPO

    # 3. Locate current GPO files
    $currentInf = Join-Path $currentGPO 'GptTmpl.inf'
    $currentPol = Join-Path $currentGPO 'Registry.pol'
    $currentAuditCsv = Join-Path $currentGPO 'audit.csv'

    # 4. Parse baseline and current settings
    Write-Log -Level Info -Module '04-Analisis' -Message 'Parsing baseline and current settings...'

    # $baselineSettings ya poblado del loop de carpetas {GUID} arriba
    $currentSettings = Parse-LGPOInf -InfPath $currentInf

    # Parse current Machine\registry.pol
    if ($currentPol -and (Test-Path $currentPol)) {
        $currentPolSettings = Parse-LGPOPol -PolPath $currentPol -Machine
        foreach ($k in $currentPolSettings.Keys) {
            if (-not $currentSettings.ContainsKey($k)) {
                $currentSettings[$k] = $currentPolSettings[$k]
            }
        }
    }

    # Parse current audit.csv
    if ($currentAuditCsv -and (Test-Path $currentAuditCsv)) {
        $currentAuditSettings = Parse-LGPOAudit -CsvPath $currentAuditCsv
        foreach ($k in $currentAuditSettings.Keys) {
            if (-not $currentSettings.ContainsKey($k)) {
                $currentSettings[$k] = $currentAuditSettings[$k]
            }
        }
    }

    # 5. Compare baseline vs current to find gaps
    Write-Log -Level Info -Module '04-Analisis' -Message 'Comparing baseline vs current settings...'
    $allGaps = @()

    foreach ($key in $allBaselineSettings.Keys) {
        $baselineValue = $allBaselineSettings[$key]
        $currentValue = $null
        if ($currentSettings.ContainsKey($key)) {
            $currentValue = $currentSettings[$key]
        }

        # A gap exists if current is missing or differs from baseline
        $isGap = $false
        if (-not $currentSettings.ContainsKey($key)) {
            $isGap = $true
            $currentValue = 'Not Configured'
        } elseif ($currentValue -ne $baselineValue) {
            $isGap = $true
        }

        if ($isGap) {
            $severity = Classify-GapSeverity -SettingName $key
            $gap = @{
                Setting     = $key
                Current     = $currentValue
                Baseline    = $baselineValue
                BaselineGPO = $baselineName
                Severity    = $severity
            }
            $allGaps += $gap
        }
    }

    # 6. Deduplicate gaps
    $uniqueGaps = $allGaps | Group-Object Setting | ForEach-Object { $_.Group | Select-Object -First 1 }
    $analysis.Gaps = $uniqueGaps

    # 7. Check for application compatibility conflicts
    Write-Log -Level Info -Module '04-Analisis' -Message 'Checking for potential conflicts...'
    $installedApps = @()
    try {
        $installedApps = Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*,
                                           HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* `
            -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object -ExpandProperty DisplayName
    } catch {
        Write-Log -Level Warn -Module '04-Analisis' -Message "Could not enumerate installed apps: $($_.Exception.Message)"
    }

    $conflictRules = @(
        @{ Setting = 'UserAccountControl'; Apps = @('*SQL Server*', '*Exchange*', '*SharePoint*', '*Citrix*', '*VMware*'); Note = 'UAC changes may break legacy apps' }
        @{ Setting = 'NetworkAccessSharingSecurityModel'; Apps = @('*SQL Server*', '*legacy*'); Note = 'Classic sharing model required by some apps' }
        @{ Setting = 'SMB1'; Apps = @('*XP*', '*2003*', '*legacy scanner*', '*old MFD*'); Note = 'SMB1 required by legacy devices' }
        @{ Setting = 'TLS1.0'; Apps = @('*IE*', '*old Java*', '*legacy web app*'); Note = 'TLS 1.0 required by legacy apps' }
        @{ Setting = 'CredentialGuard'; Apps = @('*VirtualBox*', '*VMware Workstation*', '*Android Emulator*'); Note = 'Credential Guard conflicts with some hypervisors' }
    )

    $allConflicts = @()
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

    # 8. Generate Recommendations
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

    # 9. Special handling for Server 2012
    if ($os.ProfileName -like 'Server2012*') {
        Write-Log -Level Warn -Module '04-Analisis' -Message 'Server 2012 detected - Audit Only mode'
        $analysis.Server2012Mode = $true
        $analysis.Recommendations += @{ Priority = 'Server2012'; Count = 1; Action = 'No official Microsoft baseline for Server 2012/2012R2. Use custom audit-only profile. Do not auto-apply Server 2016+ baselines.' }
    }

    # 10. Save Analysis Results
    $jsonFile = Join-Path $analysisDir 'analisis.json'
    $analysis | ConvertTo-Json -Depth 3 | Out-File -FilePath $jsonFile -Encoding UTF8
    Write-Log -Level Info -Module '04-Analisis' -Message "Analysis JSON saved to $jsonFile"

    # 11. Generate Gap Report CSV
    $gapCsv = Join-Path $analysisDir 'gaps-report.csv'
    $uniqueGaps | Select-Object Severity, Setting, Current, Baseline, BaselineGPO | Export-Csv -Path $gapCsv -NoTypeInformation -Encoding UTF8
    Write-Log -Level Info -Module '04-Analisis' -Message "Gap CSV saved to $gapCsv"

    # 12. Generate Conflict Report CSV
    if ($allConflicts.Count -gt 0) {
        $conflictCsv = Join-Path $analysisDir 'conflicts-report.csv'
        $allConflicts | Select-Object Setting, Baseline, Current, ConflictingApp, Note, Risk | Export-Csv -Path $conflictCsv -NoTypeInformation -Encoding UTF8
        Write-Log -Level Info -Module '04-Analisis' -Message "Conflict CSV saved to $conflictCsv"
    }

    # 13. Display Summary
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

Read-Host "Press Enter to continue"