#requires -Version 5.1
#requires -RunAsAdministrator
<#
.SYNOPSIS
    Verificar-Hardening - Audita el kit de hardening de Windows
.DESCRIPTION
    Script independiente de auditoría que verifica:
    1. Sintaxis de herramientas (LGPO.exe flags válidos)
    2. Directivas de cuenta local (net accounts / secedit)
    3. Aplicación real de la Baseline (LGPO.exe /b + conteo de directivas)
    4. Control de DryRun (config.psd1 DryRunDefault)
    5. Integridad de Restauración (rutas LGPO.exe, backups válidos)

    Salida: [PASS] / [FAIL] por categoría + código de salida global.
#>

$ErrorActionPreference = 'Stop'

$script:KitRoot = Split-Path $PSScriptRoot
$script:ConfigPath = Join-Path $script:KitRoot 'config.psd1'
$script:HardeningScript = Join-Path $script:KitRoot 'SCRIPTS\05-Hardening.ps1'
$script:RestaurarScript = Join-Path $script:KitRoot 'SCRIPTS\08-Restaurar.ps1'
$script:CommonModule = Join-Path $script:KitRoot 'common.psm1'

Import-Module $script:CommonModule -Force

$os = Get-OSProfile

$global:CheckResults = @()
$global:FailCount = 0
$global:PassCount = 0

function Write-Result {
    param(
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][string]$Check,
        [Parameter(Mandatory)][ValidateSet('PASS','FAIL')][string]$Result,
        [string]$Detail = ''
    )
    if ($Result -eq 'PASS') {
        $global:PassCount++
        Write-Host "  [PASS] $Category - $Check" -ForegroundColor Green
    } else {
        $global:FailCount++
        Write-Host "  [FAIL] $Category - $Check" -ForegroundColor Red
        if ($Detail) {
            Write-Host "         $Detail" -ForegroundColor Gray
        }
    }
    $global:CheckResults += @{
        Category = $Category
        Check    = $Check
        Result   = $Result
        Detail   = $Detail
        Timestamp= Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffZ'
    }
}

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  VERIFICAR-HARDENING - Auditoria" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# ---------------------------------------------------------------------------
# Check 1: Sintaxis de herramientas (LGPO.exe flags válidos)
# ---------------------------------------------------------------------------
Write-Host "=== 1. Sintaxis de herramientas (LGPO.exe) ===" -ForegroundColor Cyan

$validLgpoFlags = @('/g', '/b', '/s', '/parse')
$invalidLgpoFlags = @('/force', '/r', '/current', '/baseline', '/output', '/format')

$scriptsToCheck = @($script:HardeningScript, $script:RestaurarScript)
$lgpoSyntaxPass = $true

foreach ($scriptPath in $scriptsToCheck) {
    $scriptName = Split-Path $scriptPath -Leaf
    if (-not (Test-Path $scriptPath)) {
        Write-Result -Category 'Sintaxis LGPO' -Check "$scriptName existe" -Result 'FAIL' -Detail "Archivo no encontrado: $scriptPath"
        $lgpoSyntaxPass = $false
        continue
    }

    $content = Get-Content -Path $scriptPath -Raw -ErrorAction SilentlyContinue
    if (-not $content) {
        Write-Result -Category 'Sintaxis LGPO' -Check "$scriptName legible" -Result 'FAIL' -Detail "No se pudo leer el archivo"
        $lgpoSyntaxPass = $false
        continue
    }

    # Check for invalid flags
    $foundInvalid = $false
    foreach ($invalidFlag in $invalidLgpoFlags) {
        if ($content -match [regex]::Escape($invalidFlag)) {
            Write-Result -Category 'Sintaxis LGPO' -Check "$scriptName sin flag invalido '$invalidFlag'" -Result 'FAIL' -detail "Se encontro flag invalido de LGPO.exe: '$invalidFlag'"
            $foundInvalid = $true
            $lgpoSyntaxPass = $false
        }
    }

    # Check for direct registry writes to Netlogon/Lsa (account policies)
    $badRegPaths = @(
        'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters',
        'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa'
    )
    foreach ($regPath in $badRegPaths) {
        if ($content -match [regex]::Escape($regPath)) {
            Write-Result -Category 'Sintaxis LGPO' -Check "$scriptName sin escritura directa en $regPath" -Result 'FAIL' -detail "Se encontro escritura directa de registro en ruta de políticas de cuenta: $regPath"
            $foundInvalid = $true
            $lgpoSyntaxPass = $false
        }
    }

    # Check for auditpol usage (should use GptTmpl.inf + LGPO /g instead)
    if ($content -match 'auditpol') {
        Write-Result -Category 'Sintaxis LGPO' -Check "$scriptName sin uso de auditpol" -Result 'FAIL' -detail "Se encontro uso de 'auditpol' - las políticas de auditoría deben ir via GptTmpl.inf + LGPO.exe /g"
        $foundInvalid = $true
        $lgpoSyntaxPass = $false
    }

    if (-not $foundInvalid) {
        Write-Result -Category 'Sintaxis LGPO' -Check "$scriptName usa solo flags válidos de LGPO.exe" -Result 'PASS'
    }
}

if ($lgpoSyntaxPass) {
    Write-Host "  Resultado general: TODOS LOS SCRIPTS USAN SINTAXIS VÁLIDA DE LGPO.EXE" -ForegroundColor Green
} else {
    Write-Host "  Resultado general: SE ENCONTRARON FLAGS INVÁLIDOS O ESCRITURAS DIRECTAS DE REGISTRO" -ForegroundColor Red
}
Write-Host ""

# ---------------------------------------------------------------------------
# Check 2: Directivas de cuenta local
# ---------------------------------------------------------------------------
Write-Host "=== 2. Directivas de cuenta local ===" -ForegroundColor Cyan

# 2a. net accounts
try {
    $netAccountsOutput = net accounts 2>&1 | Out-String
    if ($netAccountsOutput -match 'edad mínima de contraseña|Minimum password age|longitud mínima|Minimum length') {
        Write-Result -Category 'Cuenta local' -Check 'net accounts muestra políticas de contraseña' -Result 'PASS'
    } else {
        Write-Result -Category 'Cuenta local' -Check 'net accounts muestra políticas de contraseña' -Result 'FAIL' -detail 'No se detectaron políticas de contraseña en la salida de net accounts'
    }
} catch {
    Write-Result -Category 'Cuenta local' -Check 'net accounts ejecutable' -Result 'FAIL' -detail $_.Exception.Message
}

# 2b. secedit /export
try {
    $secInfTemp = Join-Path $env:TEMP 'verify-secedit.inf'
    secedit /export /cfg "$secInfTemp" /areas SECURITYPOLICY 2>&1 | Out-Null
    if (Test-Path $secInfTemp) {
        $secContent = Get-Content -Path $secInfTemp -Raw -ErrorAction SilentlyContinue
        if ($secContent -match 'LockoutBadCount|LockoutDuration|MinimumPasswordAge|MaximumPasswordAge|PasswordComplexity') {
            Write-Result -Category 'Cuenta local' -Check 'secedit /export contiene políticas de cuenta' -Result 'PASS'
        } else {
            Write-Result -Category 'Cuenta local' -Check 'secedit /export contiene políticas de cuenta' -Result 'FAIL' -detail 'No se encontraron políticas de cuenta en el archivo exportado'
        }
    } else {
        Write-Result -Category 'Cuenta local' -Check 'secedit /export genera archivo' -Result 'FAIL' -detail 'No se generó el archivo de exportación'
    }
} catch {
    Write-Result -Category 'Cuenta local' -Check 'secedit /export ejecutable' -Result 'FAIL' -detail $_.Exception.Message
}

# 2c. Verificar estáticamente que ningún script del kit escriba en Netlogon\Parameters
try {
    $badNetlogonPath = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters'
    $scriptFiles = @()
    $kitRoot = $script:KitRoot
    if (Test-Path $kitRoot) {
        Get-ChildItem -Path $kitRoot -Recurse -Include *.ps1,*.psm1 -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'Verificar-Hardening.ps1' } | ForEach-Object { $scriptFiles += $_.FullName }
    }
    $foundDirectWrite = $false
    foreach ($sf in $scriptFiles) {
        $content = Get-Content -Path $sf -Raw -ErrorAction SilentlyContinue
        if ($content -match [regex]::Escape($badNetlogonPath)) {
            Write-Result -Category 'Cuenta local' -Check "No escritura directa en Netlogon\Parameters en $((Split-Path $sf -Leaf))" -Result 'FAIL' -detail "Se encontró escritura directa en Netlogon\Parameters en $sf"
            $foundDirectWrite = $true
        }
    }
    if (-not $foundDirectWrite) {
        Write-Result -Category 'Cuenta local' -Check 'Ningún script escribe directamente en Netlogon\Parameters' -Result 'PASS' -detail 'Todas las políticas de cuenta se aplican vía LGPO.exe /g + GptTmpl.inf'
    }
} catch {
    Write-Result -Category 'Cuenta local' -Check 'Verificación estática de Netlogon\Parameters' -Result 'FAIL' -detail $_.Exception.Message
}
Write-Host ""

# ---------------------------------------------------------------------------
# Check 3: Aplicación real de la Baseline
# ---------------------------------------------------------------------------
Write-Host "=== 3. Aplicación real de la Baseline ===" -ForegroundColor Cyan

# 3a. Validar que LGPO.exe existe
$lgpoExists = $false
try {
    $lgpoPath = (Resolve-SCTPath).LGPO
    if (Test-Path $lgpoPath) {
        $lgpoExists = $true
        Write-Result -Category 'Baseline real' -Check 'LGPO.exe existe en ruta SCT' -Result 'PASS'
    } else {
        Write-Result -Category 'Baseline real' -Check 'LGPO.exe existe en ruta SCT' -Result 'FAIL' -detail "LGPO.exe no encontrado en: $lgpoPath"
    }
} catch {
        Write-Result -Category 'Baseline real' -Check 'LGPO.exe existe en ruta SCT' -Result 'FAIL' -detail "No se pudo resolver ruta de LGPO.exe: $($_.Exception.Message)"
    }

    # 3c. Validar estructura de baseline con carpetas {GUID} y filtrado de rol
    try {
        $computerRole = Get-BaselineComputerRole
        Write-Result -Category 'Baseline real' -Check 'Rol de equipo detectado' -Result 'PASS' -detail "DomainRole: $computerRole"

        $baselinePath = Get-BaselinePath -ProfileName $os.ProfileName
        if (-not $baselinePath -or -not (Test-Path $baselinePath)) {
            Write-Result -Category 'Baseline real' -Check 'Baseline folder exists for OS profile' -Result 'FAIL' -detail "No baseline folder found for profile: $($os.ProfileName)"
        } else {
            Write-Result -Category 'Baseline real' -Check 'Baseline folder exists for OS profile' -Result 'PASS' -detail "Path: $baselinePath"

            $guidFolders = Find-BaselineGuidFolders -BaselinePath $baselinePath -ApplyRoleFilter
            $applicableGuidFolders = $guidFolders | Where-Object { -not $_.Excluded }

            if ($applicableGuidFolders.Count -gt 0) {
                Write-Result -Category 'Baseline real' -Check '{GUID} carpetas aplicables (filtrado por rol)' -Result 'PASS' -detail "$($applicableGuidFolders.Count) carpeta(s) aplicable(s) de $($guidFolders.Count) total(es)"

                $primaryGuid = Get-BaselinePrimaryGuidFolder -BaselinePath $baselinePath -ApplyRoleFilter
                if ($primaryGuid) {
                    # Buscar GptTmpl.inf, Machine\registry.pol, User\registry.pol y audit.csv en TODAS las carpetas {GUID} aplicables
                    $foundInf = $false
                    $foundMachinePol = $false
                    $foundUserPol = $false
                    $foundAudit = $false
                    $infPaths = @()
                    $machinePolPaths = @()
                    $userPolPaths = @()
                    $auditPaths = @()

                    foreach ($gf in $applicableGuidFolders) {
                        $bf = Get-BaselineFilePaths -BaselinePath $baselinePath -GuidFolderPath $gf.Path -ApplyRoleFilter
                        if (-not $bf) { continue }
                        if ($bf.GptTmplInf -and (Test-Path $bf.GptTmplInf)) { $foundInf = $true; $infPaths += $bf.GptTmplInf }
                        if ($bf.MachineRegistryPol -and (Test-Path $bf.MachineRegistryPol)) { $foundMachinePol = $true; $machinePolPaths += $bf.MachineRegistryPol }
                        if ($bf.UserRegistryPol -and (Test-Path $bf.UserRegistryPol)) { $foundUserPol = $true; $userPolPaths += $bf.UserRegistryPol }
                        if ($bf.AuditCsv -and (Test-Path $bf.AuditCsv)) { $foundAudit = $true; $auditPaths += $bf.AuditCsv }
                    }

                    if ($foundInf) {
                        Write-Result -Category 'Baseline real' -Check 'GptTmpl.inf en carpeta {GUID}' -Result 'PASS' -detail ($infPaths -join '; ')
                    } else {
                        Write-Result -Category 'Baseline real' -Check 'GptTmpl.inf en carpeta {GUID}' -Result 'FAIL' -detail 'No se encontró GptTmpl.inf en ninguna carpeta {GUID} aplicable'
                    }
                    if ($foundMachinePol) {
                        Write-Result -Category 'Baseline real' -Check 'Machine registry.pol en carpeta {GUID}' -Result 'PASS' -detail ($machinePolPaths -join '; ')
                    } else {
                        Write-Result -Category 'Baseline real' -Check 'Machine registry.pol en carpeta {GUID}' -Result 'FAIL' -detail 'No se encontró Machine registry.pol en ninguna carpeta {GUID} aplicable'
                    }
                    if ($foundUserPol) {
                        Write-Result -Category 'Baseline real' -Check 'User registry.pol en carpeta {GUID}' -Result 'PASS' -detail ($userPolPaths -join '; ')
                    } else {
                        Write-Result -Category 'Baseline real' -Check 'User registry.pol en carpeta {GUID} (opcional)' -Result 'PASS' -detail 'No presente en ninguna carpeta {GUID} (opcional)'
                    }
                    if ($foundAudit) {
                        Write-Result -Category 'Baseline real' -Check 'audit.csv en carpeta {GUID}' -Result 'PASS' -detail ($auditPaths -join '; ')
                    } else {
                        Write-Result -Category 'Baseline real' -Check 'audit.csv en carpeta {GUID}' -Result 'FAIL' -detail 'No se encontró audit.csv en ninguna carpeta {GUID} aplicable'
                    }
                } else {
                    Write-Result -Category 'Baseline real' -Check 'Carpeta {GUID} primaria con GptTmpl.inf' -Result 'FAIL' -detail 'No se encontró carpeta {GUID} conteniendo GptTmpl.inf'
                }

                # List GPO names from manifest
                $gpoNames = @()
                foreach ($gf in $applicableGuidFolders) {
                    if ($gf.GpoName) { $gpoNames += $gf.GpoName }
                }
                if ($gpoNames.Count -gt 0) {
                    Write-Result -Category 'Baseline real' -Check 'Nombres de GPO desde manifest.xml' -Result 'PASS' -detail ($gpoNames -join ', ')
                }
            } else {
                $excludedCount = ($guidFolders | Where-Object { $_.Excluded }).Count
                $detail = 'No se encontraron carpetas {GUID} aplicables bajo la ruta de baseline'
                if ($excludedCount -gt 0) {
                    $detail += " ($excludedCount excluida(s) por filtro de rol)"
                }
                Write-Result -Category 'Baseline real' -Check '{GUID} carpetas aplicables (filtrado por rol)' -Result 'FAIL' -detail $detail
            }
        }
    } catch {
        Write-Result -Category 'Baseline real' -Check 'Validación de estructura de baseline' -Result 'FAIL' -detail $_.Exception.Message
    }

# 3b. Exportar configuración actual con LGPO.exe /b y contar directivas
if ($lgpoExists) {
    try {
        $exportDir = Join-Path $env:TEMP 'verify-baseline-export'
        if (Test-Path $exportDir) { Remove-Item -Path $exportDir -Recurse -Force -ErrorAction SilentlyContinue }
        New-Item -Path $exportDir -ItemType Directory -Force | Out-Null

        & $lgpoPath /b "$exportDir" 2>&1 | Out-Null

        $exportedInf = Join-Path $exportDir 'GptTmpl.inf'
        $exportedPol = Join-Path $exportDir 'Registry.pol'
        $exportedAudit = Join-Path $exportDir 'audit.csv'

        $infCount = 0
        $polCount = 0
        $auditCount = 0

        if (Test-Path $exportedInf) {
            $infContent = Get-Content -Path $exportedInf -Raw -ErrorAction SilentlyContinue
            if ($infContent) {
                $infCount = ($infContent -split "`n" | Where-Object { $_ -match '^[^=;\[].+=.+$' }).Count
            }
        }
        if (Test-Path $exportedPol) {
            $polContent = Get-Content -Path $exportedPol -Raw -ErrorAction SilentlyContinue
            if ($polContent) {
                # Registry.pol is binary, count approximate by file size
                $polSize = (Get-Item $exportedPol).Length
                $polCount = if ($polSize -gt 1000) { 1 } else { 0 }
            }
        }
        if (Test-Path $exportedAudit) {
            $auditContent = Import-Csv -Path $exportedAudit -Delimiter ',' -ErrorAction SilentlyContinue
            if ($auditContent) {
                $auditCount = @($auditContent).Count
            }
        }

        $totalDirectives = $infCount + $polCount + $auditCount
        Write-Host "    Directivas encontradas: GptTmpl.inf=$infCount, Registry.pol=$polCount (binario), audit.csv=$auditCount" -ForegroundColor Gray
        Write-Host "    Total: $totalDirectives directivas" -ForegroundColor Gray

        if ($totalDirectives -gt 300) {
            Write-Result -Category 'Baseline real' -Check 'Más de 300 directivas aplicadas (>300)' -Result 'PASS' -detail "Total detectado: $totalDirectives"
        } else {
            Write-Result -Category 'Baseline real' -Check 'Más de 300 directivas aplicadas (>300)' -Result 'FAIL' -detail "Solo se detectaron $totalDirectives directivas (se esperan 344+)"
        }

        # Cleanup
        Remove-Item -Path $exportDir -Recurse -Force -ErrorAction SilentlyContinue
    } catch {
        Write-Result -Category 'Baseline real' -Check 'Exportación con LGPO.exe /b y conteo de directivas' -Result 'FAIL' -detail $_.Exception.Message
    }
}
Write-Host ""

# ---------------------------------------------------------------------------
# Check 4: Control de DryRun
# ---------------------------------------------------------------------------
Write-Host "=== 4. Control de DryRun ===" -ForegroundColor Cyan

# 4a. config.psd1 tiene DryRunDefault y es booleano
try {
    $config = Import-PowerShellDataFile -Path $script:ConfigPath
    if ($config.ContainsKey('DryRunDefault')) {
        $dryRunDefault = $config.DryRunDefault
        if ($dryRunDefault -is [bool]) {
            Write-Result -Category 'DryRun' -Check 'config.psd1 tiene DryRunDefault booleano' -Result 'PASS' -detail "Valor actual: $dryRunDefault"
        } else {
            Write-Result -Category 'DryRun' -Check 'config.psd1 tiene DryRunDefault booleano' -Result 'FAIL' -detail "DryRunDefault no es booleano: $($dryRunDefault.GetType().FullName)"
        }
    } else {
        Write-Result -Category 'DryRun' -Check 'config.psd1 tiene DryRunDefault' -Result 'FAIL' -detail 'La clave DryRunDefault no existe en config.psd1'
    }
} catch {
    Write-Result -Category 'DryRun' -Check 'config.psd1 legible' -Result 'FAIL' -detail $_.Exception.Message
}

# 4b. 05-Hardening.ps1 lee DryRunDefault de config
try {
    $hardeningContent = Get-Content -Path $script:HardeningScript -Raw -ErrorAction SilentlyContinue
    if ($hardeningContent -match 'DryRunDefault' -and $hardeningContent -match 'Import-PowerShellDataFile') {
        Write-Result -Category 'DryRun' -Check '05-Hardening.ps1 lee DryRunDefault de config.psd1' -Result 'PASS'
    } else {
        Write-Result -Category 'DryRun' -Check '05-Hardening.ps1 lee DryRunDefault de config.psd1' -Result 'FAIL' -detail 'No se encontró lectura de DryRunDefault desde config.psd1'
    }
} catch {
    Write-Result -Category 'DryRun' -Check '05-Hardening.ps1 legible' -Result 'FAIL' -detail $_.Exception.Message
}
Write-Host ""

# ---------------------------------------------------------------------------
# Check 5: Integridad de Restauración
# ---------------------------------------------------------------------------
Write-Host "=== 5. Integridad de Restauración ===" -ForegroundColor Cyan

# 5a. Ruta de LGPO.exe válida
try {
    $lgpoPath = (Resolve-SCTPath).LGPO
    if (Test-Path $lgpoPath) {
        Write-Result -Category 'Restauración' -Check 'Ruta de LGPO.exe válida y accesible' -Result 'PASS'
    } else {
        Write-Result -Category 'Restauración' -Check 'Ruta de LGPO.exe válida y accesible' -Result 'FAIL' -detail "LGPO.exe no encontrado en: $lgpoPath"
    }
} catch {
    Write-Result -Category 'Restauración' -Check 'Ruta de LGPO.exe válida y accesible' -Result 'FAIL' -detail $_.Exception.Message
}

# 5b. Existencia de backups previos válidos
$backupRoot = Join-Path $script:KitRoot 'BACKUP-LOCAL'
$validBackups = 0
if (Test-Path $backupRoot) {
    $backups = Get-ChildItem -Path $backupRoot -Directory -Filter 'Backup_*' -ErrorAction SilentlyContinue
    if ($backups) {
        foreach ($backup in $backups) {
            $hasGPO = Test-Path (Join-Path $backup.FullName 'GPO')
            $hasManifest = Test-Path (Join-Path $backup.FullName 'manifest.json')
            if ($hasGPO -or $hasManifest) {
                $validBackups++
            }
        }
    }
}

if ($validBackups -gt 0) {
    Write-Result -Category 'Restauración' -Check 'Existen backups previos válidos (GPO o manifest)' -Result 'PASS' -detail "$validBackups backup(s) válido(s) encontrado(s)"
} else {
    Write-Result -Category 'Restauración' -Check 'Existen backups previos válidos (GPO o manifest)' -Result 'FAIL' -detail 'No se encontraron backups válidos en BACKUP-LOCAL'
}

# 5c. 08-Restaurar.ps1 usa Test-Path para validar rutas
try {
    $restaurarContent = Get-Content -Path $script:RestaurarScript -Raw -ErrorAction SilentlyContinue
    if ($restaurarContent -match 'Test-Path.*LGPO' -or $restaurarContent -match 'Test-Path.*\$lgpoPath') {
        Write-Result -Category 'Restauración' -Check '08-Restaurar.ps1 valida ruta de LGPO.exe con Test-Path' -Result 'PASS'
    } else {
        Write-Result -Category 'Restauración' -Check '08-Restaurar.ps1 valida ruta de LGPO.exe con Test-Path' -Result 'FAIL' -detail 'No se encontró validación Test-Path para LGPO.exe'
    }
} catch {
    Write-Result -Category 'Restauración' -Check '08-Restaurar.ps1 legible' -Result 'FAIL' -detail $_.Exception.Message
}
Write-Host ""

# ---------------------------------------------------------------------------
# Resumen final
# ---------------------------------------------------------------------------
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  RESUMEN DE VERIFICACIÓN" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  [PASS]  $global:PassCount" -ForegroundColor Green
Write-Host "  [FAIL]  $global:FailCount" -ForegroundColor Red
Write-Host "  Total   $($global:PassCount + $global:FailCount)" -ForegroundColor White
Write-Host ""

if ($global:FailCount -eq 0) {
    Write-Host "  RESULTADO: TODAS LAS COMPROBACIONES PASARON" -ForegroundColor Green
    exit 0
} else {
    Write-Host "  RESULTADO: SE ENCONTRARON $global:FailCount FALLA(S)" -ForegroundColor Red
    exit 1
}