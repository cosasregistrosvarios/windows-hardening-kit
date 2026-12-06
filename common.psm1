#requires -Version 5.1
<#
.SYNOPSIS
    Shared module for Windows Hardening Kit - common functions and SCT integration
    Fully portable - all paths resolved relative to module location
#>

$script:ModuleRoot = $PSScriptRoot
$script:ConfigPath = Join-Path $script:ModuleRoot 'config.psd1'
$script:Config = @{}
$script:OSProfile = $null
$script:KitRoot = $script:ModuleRoot

function Get-KitRoot {
    return $script:KitRoot
}

function Get-Config {
    if ($script:Config.Count -eq 0) {
        if (Test-Path $script:ConfigPath) {
            $script:Config = Import-PowerShellDataFile -Path $script:ConfigPath
        } else {
            $script:Config = @{
                SCTPath           = ''
                BaselineProfile   = 'Auto'
                LogLevel          = 'Info'
                OutputRoot        = ''
                DomainPrecedence  = $true
                Server2012Mode    = 'AuditOnly'
                HistoryRetention  = 90
                SCTVersion        = ''
                AutoElevate       = $true
                DryRunDefault     = $false
            }
        }

        # Resolve OutputRoot relative to kit root if empty
        if (-not $script:Config.OutputRoot) {
            $script:Config.OutputRoot = $script:KitRoot
        }
    }
    return $script:Config
}

function Set-Config {
    param(
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][object]$Value
    )
    $config = Get-Config
    $config[$Key] = $Value

    # Serialize as valid PSD1 (PowerShell Data File) format
    $lines = @()
    $lines += '@{'
    foreach ($k in $config.Keys) {
        $v = $config[$k]
        $lines += "    $k = $(ConvertTo-PSD1Value $v)"
    }
    $lines += '}'
    $lines -join "`n" | Out-File -FilePath $script:ConfigPath -Encoding UTF8
    $script:Config = $config
}

function ConvertTo-PSD1Value {
    param($Value)
    if ($Value -eq $null) {
        return '$null'
    }
    switch ($Value.GetType().FullName) {
        'System.String' {
            # Escape single quotes by doubling them
            $escaped = $Value.Replace("'", "''")
            return "'$escaped'"
        }
        'System.Boolean' {
            if ($Value) { return '$true' } else { return '$false' }
        }
        'System.Int32' { return $Value.ToString() }
        'System.Int64' { return $Value.ToString() }
        'System.Double' { return $Value.ToString() }
        'System.Collections.Hashtable' {
            $inner = @()
            foreach ($ik in $Value.Keys) {
                $iv = $Value[$ik]
                $inner += "    $ik = $(ConvertTo-PSD1Value $iv)"
            }
            return "@{`n$($inner -join ";`n")`n}"
        }
        'System.Object[]' {
            $items = $Value | ForEach-Object { ConvertTo-PSD1Value $_ }
            return "@($($items -join ', '))"
        }
        default {
            # Fallback: try string representation
            $escaped = $Value.ToString().Replace("'", "''")
            return "'$escaped'"
        }
    }
}

function Get-OSProfile {
    if ($script:OSProfile) { return $script:OSProfile }

    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $version = [version]$os.Version
    $productType = $os.ProductType
    $caption = $os.Caption

    $profile = @{
        Version        = $version
        Caption        = $caption
        BuildNumber    = $version.Build
        IsServer       = ($productType -ne 1)
        IsDomainJoined = (Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain
    }

    if ($profile.IsServer) {
        if ($version.Major -eq 10 -and $version.Build -ge 20348) { $profile.ProfileName = 'Server2022' }
        elseif ($version.Major -eq 10 -and $version.Build -ge 17763) { $profile.ProfileName = 'Server2019' }
        elseif ($version.Major -eq 10 -and $version.Build -ge 14393) { $profile.ProfileName = 'Server2016' }
        elseif ($version.Major -eq 6 -and $version.Minor -eq 3) { $profile.ProfileName = 'Server2012R2' }
        elseif ($version.Major -eq 6 -and $version.Minor -eq 2) { $profile.ProfileName = 'Server2012' }
        else { $profile.ProfileName = 'ServerUnknown' }
    } else {
        if ($version.Major -eq 10 -and $version.Build -ge 22000) { $profile.ProfileName = 'Windows11' }
        elseif ($version.Major -eq 10) { $profile.ProfileName = 'Windows10' }
        else { $profile.ProfileName = 'WindowsUnknown' }
    }

    $script:OSProfile = $profile
    return $profile
}

function Resolve-SCTPath {
    $config = Get-Config
    $basePath = $config.SCTPath

    # 1. Explicit config path
    if ($basePath -and (Test-Path $basePath)) {
        # Path is valid as-is
    }
    # 2. Environment variable
    elseif (-not $basePath) {
        $envPath = $env:SCT_PATH
        if ($envPath -and (Test-Path $envPath)) {
            $basePath = $envPath
        }
    }
    # 3. Local SCT folder in kit (portable)
    if (-not $basePath -or -not (Test-Path $basePath)) {
        $localSCT = Join-Path $script:KitRoot 'SCT'
        if (Test-Path (Join-Path $localSCT 'LGPO\LGPO.exe')) {
            $basePath = $localSCT
        }
    }
    # 4. Common system locations (fallback)
    if (-not $basePath -or -not (Test-Path $basePath)) {
        $defaultPaths = @(
            'C:\SCT',
            'C:\Tools\SCT',
            "$env:ProgramFiles\Microsoft Security Compliance Toolkit",
            "$env:ProgramFiles(x86)\Microsoft Security Compliance Toolkit"
        )
        foreach ($p in $defaultPaths) {
            if (Test-Path (Join-Path $p 'LGPO\LGPO.exe')) {
                $basePath = $p
                break
            }
        }
    }

    if (-not $basePath -or -not (Test-Path $basePath)) {
        throw "SCT path not configured. Set SCTPath in config.psd1, \$env:SCT_PATH, or place SCT tools in .\SCT\"
    }

    $tools = @{
        PolicyAnalyzer     = Join-Path $basePath 'PolicyAnalyzer\PolicyAnalyzer.exe'
        LGPO               = Join-Path $basePath 'LGPO\LGPO.exe'
        SetObjectSecurity  = Join-Path $basePath 'SetObjectSecurity\SetObjectSecurity.exe'
        GPO2PolicyRules    = Join-Path $basePath 'GPO2PolicyRules\GPO2PolicyRules.exe'
        BaselinesRoot      = Join-Path $basePath 'Baselines'
    }

    $missing = @()
    foreach ($key in $tools.Keys) {
        if ($key -ne 'BaselinesRoot' -and -not (Test-Path $tools[$key])) {
            $missing += $key
        }
    }
    if ($missing.Count -gt 0) {
        Write-Warning "SCT tools not found in ${basePath}: $($missing -join ', ')"
    }

    return $tools
}

function Get-BaselinePath {
    param(
        [string]$ProfileName = ''
    )
    if (-not $ProfileName) {
        $os = Get-OSProfile
        $ProfileName = $os.ProfileName
    }

    # 1. SCT Baselines (from Resolve-SCTPath)
    $sctBaselinesRoot = (Resolve-SCTPath).BaselinesRoot
    $sctBaselinePath = Join-Path $sctBaselinesRoot $ProfileName
    if (Test-Path $sctBaselinePath) {
        return $sctBaselinePath
    }

    # 2. Local baselines in kit (portable)
    $localBaselines = Join-Path $script:KitRoot "SCT\BASELINES\$ProfileName"
    if (Test-Path $localBaselines) {
        return $localBaselines
    }

    return $null
}

function Write-Log {
    param(
        [Parameter(Mandatory)][ValidateSet('Debug','Info','Warn','Error')][string]$Level,
        [Parameter(Mandatory)][string]$Message,
        [string]$Module = 'Unknown',
        [hashtable]$Context = @{},
        [Exception]$Exception
    )

    $config = Get-Config
    $levels = @{ Debug=0; Info=1; Warn=2; Error=3 }
    $cfgLevel = if ($config.LogLevel) { $config.LogLevel } else { 'Info' }
    if ($levels[$Level] -lt $levels[$cfgLevel]) { return }

    $logEntry = [ordered]@{
        timestamp = (Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ')
        level     = $Level
        module    = $Module
        message   = $Message
        context   = $Context
    }
    if ($Exception) {
        $logEntry.exception = @{
            type    = $Exception.GetType().FullName
            message = $Exception.Message
            stack   = $Exception.StackTrace
        }
    }

    $logDir = Join-Path $config.OutputRoot 'LOGS'
    if (-not (Test-Path $logDir)) { New-Item -Path $logDir -ItemType Directory -Force | Out-Null }
    $logFile = Join-Path $logDir "$Module-$(Get-Date -Format 'yyyyMMdd').log"
    $logEntry | ConvertTo-Json -Compress -Depth 5 | Out-File -FilePath $logFile -Encoding UTF8 -Append

    $color = switch ($Level) { 'Debug' { 'Gray' } 'Info' { 'Green' } 'Warn' { 'Yellow' } 'Error' { 'Red' } }
    Write-Host "[$Level] ${Module}: $Message" -ForegroundColor $color
}

function Get-OutputPath {
    param([string]$SubFolder = '')
    $config = Get-Config
    $base = $config.OutputRoot
    if ($SubFolder) { return Join-Path $base $SubFolder }
    return $base
}

function New-TimestampedFolder {
    param(
        [Parameter(Mandatory)][string]$BasePath,
        [string]$Prefix = ''
    )
    $ts = Get-Date -Format 'yyyyMMdd-HHmmss'
    $name = if ($Prefix) { "${Prefix}_$ts" } else { $ts }
    $path = Join-Path $BasePath $name
    New-Item -Path $path -ItemType Directory -Force | Out-Null
    return $path
}

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-Elevated {
    param(
        [Parameter(Mandatory)][string]$Command,
        [string]$Arguments = '',
        [string]$WorkingDirectory
    )
    if (Test-Admin) {
        return & $Command $Arguments
    }
    $config = Get-Config
    if (-not $config.AutoElevate) {
        throw "Administrator privileges required. Run PowerShell as Administrator."
    }
    Write-Log -Level Warn -Module 'Elevation' -Message 'Re-launching with Administrator privileges...'
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = 'powershell.exe'
    $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -Command `"& '$Command' $Arguments`""
    $psi.Verb = 'runas'
    if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
    $psi.UseShellExecute = $true
    [System.Diagnostics.Process]::Start($psi).WaitForExit()
}

function Invoke-LGPO {
    param(
        [Parameter(Mandatory)][ValidateSet('Backup','Restore','Apply','Report')][string]$Action,
        [string]$GPOPath,
        [string]$SettingsFile,
        [string]$OutputFile,
        [switch]$Force
    )
    $tools = Resolve-SCTPath
    $lgpo = $tools.LGPO
    if (-not (Test-Path $lgpo)) { throw "LGPO.exe not found at $lgpo" }

    $args = @()
    switch ($Action) {
        'Backup'  { $args += "/b `"$GPOPath`"" }
        'Restore' { $args += "/g `"$GPOPath`"" }
        'Apply'   {
            if (-not $SettingsFile) { throw "SettingsFile required for Apply action" }
            $args += "/s `"$SettingsFile`""
        }
        'Report'  {
            $args += "/r"
            if ($OutputFile) { $args += "`"$OutputFile`"" }
        }
    }
    if ($Force) { $args += "/force" }

    $cmd = "& `"$lgpo`" $($args -join ' ')"
    Write-Log -Level Debug -Module 'LGPO' -Message "Executing: $cmd"
    $result = Invoke-Expression $cmd
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        Write-Log -Level Error -Module 'LGPO' -Message "LGPO exited with code $exitCode" -Context @{Command=$cmd}
        throw "LGPO failed with exit code $exitCode"
    }
    return $result
}

function Invoke-PolicyAnalyzer {
    param(
        [Parameter(Mandatory)][string]$CurrentGPO,
        [Parameter(Mandatory)][string]$BaselineGPO,
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateSet('Excel','CSV','HTML')][string]$Format = 'Excel'
    )
    $tools = Resolve-SCTPath
    $pa = $tools.PolicyAnalyzer
    if (-not (Test-Path $pa)) { throw "PolicyAnalyzer.exe not found at $pa" }

    $ext = switch ($Format) { 'Excel' { 'xlsx' } 'CSV' { 'csv' } 'HTML' { 'html' } }
    $outputFile = Join-Path $OutputPath "PolicyDiff_$(Get-Date -Format 'yyyyMMdd-HHmmss').$ext"

    $args = @(
        "/current `"$CurrentGPO`"",
        "/baseline `"$BaselineGPO`"",
        "/output `"$outputFile`"",
        "/format $Format"
    )

    $cmd = "& `"$pa`" $($args -join ' ')"
    Write-Log -Level Debug -Module 'PolicyAnalyzer' -Message "Executing: $cmd"
    $result = Invoke-Expression $cmd
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        Write-Log -Level Error -Module 'PolicyAnalyzer' -Message "PolicyAnalyzer exited with code $exitCode" -Context @{Command=$cmd}
        throw "PolicyAnalyzer failed with exit code $exitCode"
    }
    return $outputFile
}

function Invoke-SetObjectSecurity {
    param(
        [Parameter(Mandatory)][string]$ObjectPath,
        [Parameter(Mandatory)][string]$SDDL,
        [ValidateSet('File','Registry','Service','Printer','Kernel')][string]$ObjectType = 'File',
        [switch]$Force
    )
    $tools = Resolve-SCTPath
    $sos = $tools.SetObjectSecurity
    if (-not (Test-Path $sos)) { throw "SetObjectSecurity.exe not found at $sos" }

    $typeMap = @{ File='1'; Registry='2'; Service='3'; Printer='4'; Kernel='5' }
    $args = @(
        "/object `"$ObjectPath`"",
        "/type $($typeMap[$ObjectType])",
        "/sddl `"$SDDL`""
    )
    if ($Force) { $args += "/force" }

    $cmd = "& `"$sos`" $($args -join ' ')"
    Write-Log -Level Debug -Module 'SetObjectSecurity' -Message "Executing: $cmd"
    $result = Invoke-Expression $cmd
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        Write-Log -Level Error -Module 'SetObjectSecurity' -Message "SetObjectSecurity exited with code $exitCode" -Context @{Command=$cmd}
        throw "SetObjectSecurity failed with exit code $exitCode"
    }
    return $result
}

function Invoke-GPO2PolicyRules {
    param(
        [Parameter(Mandatory)][string]$GPOPath,
        [Parameter(Mandatory)][string]$OutputDir
    )
    $tools = Resolve-SCTPath
    $gpo2pr = $tools.GPO2PolicyRules
    if (-not (Test-Path $gpo2pr)) { throw "GPO2PolicyRules.exe not found at $gpo2pr" }

    $args = @(
        "/gpo `"$GPOPath`"",
        "/out `"$OutputDir`""
    )

    $cmd = "& `"$gpo2pr`" $($args -join ' ')"
    Write-Log -Level Debug -Module 'GPO2PolicyRules' -Message "Executing: $cmd"
    $result = Invoke-Expression $cmd
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        Write-Log -Level Error -Module 'GPO2PolicyRules' -Message "GPO2PolicyRules exited with code $exitCode" -Context @{Command=$cmd}
        throw "GPO2PolicyRules failed with exit code $exitCode"
    }
    return $result
}

function Get-AvailableBaselines {
    $tools = Resolve-SCTPath
    $baselinesRoot = $tools.BaselinesRoot
    $localBaselines = Join-Path $script:KitRoot 'SCT\BASELINES'

    $profiles = @()
    if (Test-Path $baselinesRoot) {
        Get-ChildItem -Path $baselinesRoot -Directory | ForEach-Object {
            $profiles += @{ Name = $_.Name; Source = 'SCT'; Path = $_.FullName }
        }
    }
    if (Test-Path $localBaselines) {
        Get-ChildItem -Path $localBaselines -Directory | ForEach-Object {
            if (-not ($profiles | Where-Object { $_.Name -eq $_.Name })) {
                $profiles += @{ Name = $_.Name; Source = 'Local'; Path = $_.FullName }
            }
        }
    }
    return $profiles
}

Export-ModuleMember -Function Get-KitRoot, Get-Config, Set-Config, Get-OSProfile, Resolve-SCTPath, Get-BaselinePath, Get-OutputPath, Write-Log, New-TimestampedFolder, Test-Admin, Invoke-Elevated, Invoke-LGPO, Invoke-PolicyAnalyzer, Invoke-SetObjectSecurity, Invoke-GPO2PolicyRules, Get-AvailableBaselines