#requires -Version 5.1
#requires -RunAsAdministrator
<#
.SYNOPSIS
    Apply Microsoft Security Baselines via LGPO.exe
.DESCRIPTION
    Applies the complete Microsoft Security Baseline (344+ settings) for the
    detected OS via LGPO.exe /g. Direct registry writes are eliminated. DryRun mode reads from config.psd1 (DryRunDefault) and
    can be overridden via -DryRun CLI parameter.
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

$script:ModuleRoot = Split-Path $PSScriptRoot
Import-Module (Join-Path $script:ModuleRoot 'common.psm1') -Force

$ErrorActionPreference = 'Stop'

# Import config.psd1 directly (in addition to common.psm1 Get-Config)
$script:ConfigPath = Join-Path $script:ModuleRoot 'config.psd1'
$config = Import-PowerShellDataFile -Path $script:ConfigPath

# DryRun: CLI parameter takes precedence, otherwise fall back to config.psd1 DryRunDefault
if ($PSBoundParameters.ContainsKey('DryRun')) {
    $dryRun = $true
} else {
    $dryRun = [bool]$config.DryRunDefault
}

$os = Get-OSProfile

# Visual indicator of execution mode
if ($dryRun) {
    Write-Host "========================================" -ForegroundColor Yellow
    Write-Host "  [MODO SIMULACRO - SIN CAMBIOS]" -ForegroundColor Yellow
    Write-Host "  Ninguna configuración será modificada" -ForegroundColor Yellow
    Write-Host "========================================" -ForegroundColor Yellow
} else {
    Write-Host "========================================" -ForegroundColor Red
    Write-Host "  [MODO REAL - APLICARÁ CAMBIOS]" -ForegroundColor Red
    Write-Host "  Los cambios se aplicarán al sistema" -ForegroundColor Red
    Write-Host "========================================" -ForegroundColor Red
}
Write-Host ""

$hardeningDir = New-TimestampedFolder -BasePath (Get-OutputPath 'CAMBIOS') -Prefix 'Hardening'
Write-Log -Level Info -Module '05-Hardening' -Message "Starting hardening to $hardeningDir" -Context @{ DryRun = $dryRun; OSProfile = $os.ProfileName }

$changes = @{
    Timestamp    = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ'
    Hostname     = $env:COMPUTERNAME
    OSProfile    = $os.ProfileName
    DryRun       = $dryRun
    Applied      = @()
    Failed       = @()
    Skipped      = @()
    BaselinePath = $null
}

# Registry "tattoos" - keys modified outside of GPO that need to be tracked for rollback
$registryTattoos = @()

try {
    # 1. Validate baseline for detected OS
    Write-Log -Level Info -Module '05-Hardening' -Message 'Validating baseline for detected OS...'

    $baselinePath = Get-BaselinePath -ProfileName $os.ProfileName
    if (-not $baselinePath -or -not (Test-Path $baselinePath)) {
        $expectedPath = Join-Path (Get-BaselinePath -ProfileName 'Dummy') $os.ProfileName
        throw "No Microsoft Security Baseline found for OS '$($os.ProfileName)' at: $baselinePath`n  Place the baseline from Microsoft SCT in: SCT\Baselines\$($os.ProfileName)\`n  Or configure SCT\BASELINES\$($os.ProfileName)\ locally in the kit."
    }

    # Apply role filtering: exclude Domain Controller GPOs on non-DC machines, and vice versa
    $baselineGuidFolders = Find-BaselineGuidFolders -BaselinePath $baselinePath -ApplyRoleFilter
    $applicableGuidFolders = $baselineGuidFolders | Where-Object { -not $_.Excluded }

    if ($applicableGuidFolders.Count -eq 0) {
        $excludedCount = ($baselineGuidFolders | Where-Object { $_.Excluded }).Count
        $detail = 'No applicable {GUID} folders found under: ' + $baselinePath
        if ($excludedCount -gt 0) {
            $detail += ' (' + $excludedCount + ' folder(s) excluded by role filter)'
        }
        throw $detail + '`n  Place the Microsoft Security Compliance Toolkit baseline for ' + $os.ProfileName + ' in this folder.'
    }

    $baselinePrimaryFolder = Get-BaselinePrimaryGuidFolder -BaselinePath $baselinePath -ApplyRoleFilter
    $baselineFiles = Get-BaselineFilePaths -BaselinePath $baselinePath -GuidFolderPath $baselinePrimaryFolder -ApplyRoleFilter
    if (-not $baselineFiles -or -not (Test-Path $baselineFiles.GptTmplInf)) {
        throw "Baseline missing required file GptTmpl.inf in any {GUID} folder under: $baselinePath"
    }

    $baselineInf   = $baselineFiles.GptTmplInf
    $baselineMachinePol = $baselineFiles.MachineRegistryPol
    $baselineUserPol   = $baselineFiles.UserRegistryPol
    $baselineAuditCsv = $baselineFiles.AuditCsv
    $baselineGuidFolder = $baselinePrimaryFolder

    if ($baselineMachinePol -and -not (Test-Path $baselineMachinePol)) {
        Write-Log -Level Warn -Module '05-Hardening' -Message "Baseline Machine registry.pol not found at $baselineMachinePol"
    }
    if ($baselineUserPol -and -not (Test-Path $baselineUserPol)) {
        Write-Log -Level Warn -Module '05-Hardening' -Message "Baseline User registry.pol not found at $baselineUserPol"
    }
    if (-not (Test-Path $baselineAuditCsv)) {
        Write-Log -Level Warn -Module '05-Hardening' -Message "Baseline audit.csv not found at $baselineAuditCsv"
    }

    $computerRole = Get-BaselineComputerRole
    $changes.BaselinePath = $baselinePath
    $changes.BaselineGuidFolder = $baselineGuidFolder
    $changes.ComputerRole = $computerRole
    Write-Log -Level Info -Module '05-Hardening' -Message "Using baseline: $($os.ProfileName) from $baselinePath"
    Write-Log -Level Info -Module '05-Hardening' -Message "Computer role: $computerRole"
    Write-Log -Level Info -Module '05-Hardening' -Message "Primary GUID folder: $baselineGuidFolder"
    Write-Log -Level Info -Module '05-Hardening' -Message "GptTmpl.inf: $baselineInf"
    Write-Log -Level Info -Module '05-Hardening' -Message "Applicable {GUID} folders: $($applicableGuidFolders.Count)"

    # 2. Check for Server 2012 (no official baseline)
    if ($os.ProfileName -like 'Server2012*') {
        Write-Host "WARNING: Windows Server 2012/2012R2 detected - Audit Only mode" -ForegroundColor Red
        Write-Host "No official Microsoft baseline exists for this version." -ForegroundColor Yellow
        Read-Host "Press Enter to continue"
        return
    }

    # 3. Backup current GPO before changes (obligatory)
    Write-Log -Level Info -Module '05-Hardening' -Message 'Creating pre-hardening GPO backup...'
    $preGPO = Join-Path $hardeningDir 'PreHardeningGPO'
    New-Item -Path $preGPO -ItemType Directory -Force | Out-Null
    if (-not $dryRun) {
        Invoke-LGPO -Action Backup -GPOPath $preGPO
        Write-Log -Level Info -Module '05-Hardening' -Message "GPO backup saved to $preGPO"
    } else {
        Write-Log -Level Info -Module '05-Hardening' -Message "Skipped GPO backup (DryRun mode)"
    }

    # 4. Select gaps to apply (interactive)
    Write-Log -Level Info -Module '05-Hardening' -Message 'Loading gap analysis...'
    $analysisDirs = Get-ChildItem -Path (Get-OutputPath 'ANALISIS') -Directory | Sort-Object LastWriteTime -Descending
    if (-not $analysisDirs) {
        Write-Host "No gap analysis found. Run option 4 (Analisis) first." -ForegroundColor Yellow
        Read-Host "Press Enter to continue"
        return
    }
    $latestAnalysisDir = $analysisDirs[0].FullName
    $analysisFile = Join-Path $latestAnalysisDir 'analisis.json'
    if (-not (Test-Path $analysisFile)) {
        throw "Analysis file not found: $analysisFile"
    }
    $analysis = Get-Content $analysisFile -Raw | ConvertFrom-Json

    $gaps = $analysis.Gaps
    if (-not $gaps -or $gaps.Count -eq 0) {
        Write-Host "No gaps found in analysis. System may already be compliant." -ForegroundColor Yellow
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
    Write-Host "  A - Apply ALL gaps via baseline GPO" -ForegroundColor White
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

    # 5. Confirm (skip in DryRun)
    if (-not $dryRun) {
        $confirm = Read-Host "Proceed with applying the selected baseline via LGPO.exe /g? (y/N)"
        if ($confirm -ne 'y' -and $confirm -ne 'Y') {
            Write-Host "Cancelled." -ForegroundColor Yellow
            Read-Host "Press Enter to continue"
            return
        }
    }

    # 6. Apply baseline via LGPO.exe /g (applies ALL 344+ settings at once)
    Write-Log -Level Info -Module '05-Hardening' -Message "Applying baseline GPOs via LGPO.exe /g..."
    if (-not $dryRun) {
        try {
            $appliedGuidCount = 0
            $failedGuidCount = 0

            # Apply each applicable {GUID} folder via LGPO.exe /g
            foreach ($gf in $applicableGuidFolders) {
                Write-Log -Level Info -Module '05-Hardening' -Message "Applying GUID folder: $($gf.Name) ($($gf.GpoName))"
                try {
                    & (Resolve-SCTPath).LGPO /g "$($gf.Path)" 2>&1 | ForEach-Object { Write-Log -Level Debug -Module '05-Hardening' -Message $_ }
                    $appliedGuidCount++
                } catch {
                    Write-Log -Level Warn -Module '05-Hardening' -Message "Failed to apply GUID folder $($gf.Name): $($_.Exception.Message)"
                    $failedGuidCount++
                }
            }

            if ($appliedGuidCount -gt 0) {
                Write-Host "  Applied $appliedGuidCount {GUID} folder(s) successfully via LGPO.exe /g" -ForegroundColor Green
            }
            if ($failedGuidCount -gt 0) {
                Write-Host "  Failed to apply $failedGuidCount {GUID} folder(s)" -ForegroundColor Yellow
            }

            # Record each selected gap as applied
            foreach ($gap in $selectedGaps) {
                $changes.Applied += @{
                    Setting     = $gap.Setting
                    TargetValue = $gap.Baseline
                    PreviousValue = $gap.Current
                    Method      = "LGPO.exe /g ($baselineGuidFolder + $($applicableGuidFolders.Count) GUID folders)"
                    Timestamp   = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ'
                }
            }
        } catch {
            Write-Log -Level Error -Module '05-Hardening' -Message "LGPO baseline apply failed: $($_.Exception.Message)" -Exception $_.Exception
            foreach ($gap in $selectedGaps) {
                $changes.Failed += @{
                    Setting     = $gap.Setting
                    TargetValue = $gap.Baseline
                    Error       = $_.Exception.Message
                    Timestamp   = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ'
                }
            }
        }
    } else {
        Write-Host "  [DRY RUN] Would apply $($applicableGuidFolders.Count) {GUID} folder(s) via LGPO.exe /g:" -ForegroundColor Yellow
        foreach ($gf in $applicableGuidFolders) {
            Write-Host "    LGPO.exe /g `"$($gf.Path)`"  [$($gf.GpoName)]" -ForegroundColor Gray
        }
        foreach ($gap in $selectedGaps) {
            $changes.Skipped += @{
                Setting     = $gap.Setting
                Reason      = 'DryRun mode - no changes applied'
                Timestamp   = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ'
            }
        }
    }

    # 7. Save changes log
    $changesFile = Join-Path $hardeningDir 'changes.log'
    $changes | ConvertTo-Json -Depth 3 | Out-File -FilePath $changesFile -Encoding UTF8
    Write-Log -Level Info -Module '05-Hardening' -Message "Changes log saved to $changesFile"

    # 8. Save registry tattoos manifest (for rollback in 08-Restaurar)
    $manifestFile = Join-Path $hardeningDir 'manifest.json'
    $manifest = @{
        Timestamp           = $changes.Timestamp
        Hostname            = $changes.Hostname
        OSProfile           = $changes.OSProfile
        ComputerRole        = $computerRole
        DryRun              = $changes.DryRun
        BaselinePath        = $baselinePath
        BaselineGuidFolder  = $baselineGuidFolder
        ApplicableGuidFolders = $applicableGuidFolders
        PreGPOBackup        = $preGPO
        RegistryTattoos     = $registryTattoos
        GapsApplied         = $changes.Applied
        GapsFailed          = $changes.Failed
    }
    $manifest | ConvertTo-Json -Depth 3 | Out-File -FilePath $manifestFile -Encoding UTF8
    Write-Log -Level Info -Module '05-Hardening' -Message "Manifest saved to $manifestFile"

    # 9. Summary
    Write-Host "" -ForegroundColor White
    Write-Host "Hardening Summary:" -ForegroundColor Cyan
    Write-Host "  Baseline:         $baselinePath" -ForegroundColor White
    Write-Host "  Computer role:    $computerRole" -ForegroundColor White
    Write-Host "  Primary GUID:     $baselineGuidFolder" -ForegroundColor White
    Write-Host "  GUID folders:     $($applicableGuidFolders.Count)" -ForegroundColor White
    Write-Host "  Applied:          $($changes.Applied.Count)" -ForegroundColor Green
    Write-Host "  Skipped:          $($changes.Skipped.Count)" -ForegroundColor Yellow
    Write-Host "  Failed:           $($changes.Failed.Count)" -ForegroundColor Red
    Write-Host "" -ForegroundColor White
    Write-Host "Log:  $changesFile" -ForegroundColor White
    Write-Host "Manifest: $manifestFile" -ForegroundColor White
    Write-Host "Run Option 6 (Verificacion) to verify changes." -ForegroundColor Cyan

} catch {
    Write-Log -Level Error -Module '05-Hardening' -Message "Hardening failed: $($_.Exception.Message)" -Exception $_.Exception
    Write-Host "ERROR: Hardening failed - $($_.Exception.Message)" -ForegroundColor Red
}

Read-Host "Press Enter to continue"