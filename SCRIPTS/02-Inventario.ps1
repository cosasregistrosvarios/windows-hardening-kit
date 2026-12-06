#requires -Version 5.1
<#
.SYNOPSIS
    Collect system inventory (OS, software, services, users, GPO, etc.)
#>

$script:ModuleRoot = Split-Path $PSScriptRoot
Import-Module (Join-Path $script:ModuleRoot 'common.psm1') -Force

$config = Get-Config
$os = Get-OSProfile

$auditDir = New-TimestampedFolder -BasePath (Get-OutputPath 'AUDITORIAS') -Prefix 'Inventario'
Write-Log -Level Info -Module '02-Inventario' -Message "Starting inventory to $auditDir"

$inventory = @{
    Timestamp    = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ'
    Hostname     = $env:COMPUTERNAME
    OSProfile    = $os.ProfileName
    OSVersion    = $os.Version.ToString()
    IsDomainJoined = $os.IsDomainJoined
}

try {
    # 1. OS Information
    Write-Log -Level Info -Module '02-Inventario' -Message 'Collecting OS information...'
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem
    $bios = Get-CimInstance -ClassName Win32_BIOS

    $inventory.OS = @{
        Caption       = $osInfo.Caption
        Version       = $osInfo.Version
        BuildNumber   = $osInfo.BuildNumber
        InstallDate   = $osInfo.InstallDate
        LastBootUp    = $osInfo.LastBootUpTime
        Manufacturer  = $cs.Manufacturer
        Model         = $cs.Model
        TotalMemoryGB = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
        BIOSVersion   = $bios.SMBIOSBIOSVersion
        BIOSDate      = $bios.ReleaseDate
    }

    # 2. Hotfixes / Updates
    Write-Log -Level Info -Module '02-Inventario' -Message 'Collecting installed updates...'
    $hotfixes = Get-HotFix | Select-Object HotFixID, Description, InstalledOn, InstalledBy | Sort-Object InstalledOn -Descending
    $inventory.Hotfixes = $hotfixes | Select-Object -First 50
    $inventory.HotfixCount = $hotfixes.Count

    # 3. Installed Software
    Write-Log -Level Info -Module '02-Inventario' -Message 'Collecting installed software...'
    $software = Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*,
                                 HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* `
        | Where-Object { $_.DisplayName } `
        | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation `
        | Sort-Object DisplayName
    $inventory.Software = $software | Select-Object -First 100
    $inventory.SoftwareCount = $software.Count

    # 4. Services
    Write-Log -Level Info -Module '02-Inventario' -Message 'Collecting services...'
    $services = Get-CimInstance -ClassName Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName | Sort-Object Name
    $inventory.Services = $services
    $inventory.ServiceCount = $services.Count

    # 5. Running Processes (top 30 by CPU)
    Write-Log -Level Info -Module '02-Inventario' -Message 'Collecting top processes...'
    $processes = Get-Process | Sort-Object CPU -Descending | Select-Object -First 30 Id, ProcessName, CPU, WS, Handles, StartTime
    $inventory.TopProcesses = $processes

    # 6. Local Users and Groups
    Write-Log -Level Info -Module '02-Inventario' -Message 'Collecting local users/groups...'
    $users = Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordExpires, Description
    $groups = Get-LocalGroup | Select-Object Name, Description
    $groupMembers = @{}
    foreach ($g in $groups) {
        $members = Get-LocalGroupMember -Group $g.Name | Select-Object Name, ObjectClass
        $groupMembers[$g.Name] = $members
    }
    $inventory.LocalUsers = $users
    $inventory.LocalGroups = $groups
    $inventory.GroupMembers = $groupMembers

    # 7. Network Configuration
    Write-Log -Level Info -Module '02-Inventario' -Message 'Collecting network config...'
    $netAdapters = Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, MacAddress, LinkSpeed
    $ipConfig = Get-NetIPConfiguration | Select-Object InterfaceAlias, IPv4Address, IPv6Address, DNSServer
    $firewallProfiles = Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction
    $inventory.Network = @{
        Adapters      = $netAdapters
        IPConfig      = $ipConfig
        Firewall      = $firewallProfiles
    }

    # 8. Current Local GPO Settings (via LGPO report)
    Write-Log -Level Info -Module '02-Inventario' -Message 'Collecting current GPO settings...'
    try {
        $gpoReport = Join-Path $auditDir 'gpo-report.txt'
        Invoke-LGPO -Action Report -OutputFile $gpoReport
        $inventory.GPOReportPath = $gpoReport
    } catch {
        $inventory.GPOReportError = $_.Exception.Message
        Write-Log -Level Warn -Module '02-Inventario' -Message "GPO report failed: $($_.Exception.Message)"
    }

    # 9. BitLocker Status
    Write-Log -Level Info -Module '02-Inventario' -Message 'Checking BitLocker...'
    $blv = Get-BitLockerVolume -ErrorAction SilentlyContinue
    $inventory.BitLocker = $blv | Select-Object MountPoint, VolumeStatus, EncryptionPercentage, ProtectionStatus, KeyProtector

    # 10. Windows Defender Status
    Write-Log -Level Info -Module '02-Inventario' -Message 'Checking Windows Defender...'
    try {
        $defender = Get-MpPreference
        $inventory.Defender = @{
            DisableRealtimeMonitoring = $defender.DisableRealtimeMonitoring
            DisableBehaviorMonitoring = $defender.DisableBehaviorMonitoring
            DisableIOAVProtection     = $defender.DisableIOAVProtection
            DisableScriptScanning     = $defender.DisableScriptScanning
            SignatureUpdateInterval   = $defender.SignatureUpdateInterval
        }
    } catch {
        $inventory.DefenderError = $_.Exception.Message
    }

    # Save JSON
    $jsonFile = Join-Path $auditDir 'inventario.json'
    $inventory | ConvertTo-Json -Depth 3 | Out-File -FilePath $jsonFile -Encoding UTF8
    Write-Log -Level Info -Module '02-Inventario' -Message "Inventory JSON saved to $jsonFile"

    # Save CSV Summary
    $csvFile = Join-Path $auditDir 'inventario-summary.csv'
    @(
        [pscustomobject]@{ Category='OS'; Item=$inventory.OS.Caption; Value=$inventory.OS.Version }
        [pscustomobject]@{ Category='Updates'; Item='Count'; Value=$inventory.HotfixCount }
        [pscustomobject]@{ Category='Software'; Item='Count'; Value=$inventory.SoftwareCount }
        [pscustomobject]@{ Category='Services'; Item='Total'; Value=$inventory.ServiceCount }
        [pscustomobject]@{ Category='Services'; Item='Running'; Value=($inventory.Services | Where-Object { $_.State -eq 'Running' }).Count }
        [pscustomobject]@{ Category='Users'; Item='Total'; Value=$inventory.LocalUsers.Count }
        [pscustomobject]@{ Category='Users'; Item='Enabled'; Value=($inventory.LocalUsers | Where-Object { $_.Enabled }).Count }
    ) | Export-Csv -Path $csvFile -NoTypeInformation -Encoding UTF8
    Write-Log -Level Info -Module '02-Inventario' -Message "CSV summary saved to $csvFile"

    Write-Host "Inventory completed successfully!" -ForegroundColor Green
    Write-Host "JSON:  $jsonFile" -ForegroundColor White
    Write-Host "CSV:   $csvFile" -ForegroundColor White

} catch {
    Write-Log -Level Error -Module '02-Inventario' -Message "Inventory failed: $($_.Exception.Message)" -Exception $_.Exception
    Write-Host "ERROR: Inventory failed - $($_.Exception.Message)" -ForegroundColor Red
}

Read-Host "Press Enter to continue"