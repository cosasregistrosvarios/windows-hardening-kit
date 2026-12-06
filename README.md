# Windows Hardening Kit

Unified Windows hardening framework integrating Microsoft Security Compliance Toolkit (SCT) tools for consistent, auditable security configuration across Windows 10, Windows 11, and Windows Server.

**100% Portable** - Runs from any path (USB, network share, local folder) without installation.

## Architecture

```
Windows-Hardening-Kit/
├── Iniciar.bat                    # Launcher (requests Admin, runs menu)
├── SCT\                           # Microsoft SCT tools (place here for portability)
│   ├── PolicyAnalyzer\
│   ├── LGPO\
│   ├── SetObjectSecurity\
│   ├── GPO2PolicyRules\
│   └── BASELINES\                 # Security baselines per OS version
│       ├── Windows10\
│       ├── Windows11\
│       ├── Server2012\
│       └── Server2016\
├── SCRIPTS\                       # Execution modules
│   ├── 00-Inicio.ps1             # Main menu entry point
│   ├── 01-Backup-Local.ps1       # Backup GPO, registry, ACLs
│   ├── 02-Inventario.ps1         # System inventory collection
│   ├── 03-Auditoria.ps1          # Security audit (secedit, auditpol, etc.)
│   ├── 04-Analisis.ps1           # Gap analysis vs. baselines
│   ├── 05-Hardening.ps1          # Apply selected hardening
│   ├── 06-Verificacion.ps1       # Post-hardening verification
│   └── 07-Informe.ps1            # Report generation + history
├── BACKUP-LOCAL\                  # Timestamped backups (auto-created)
├── AUDITORIAS\                    # Audit outputs (auto-created)
├── ANALISIS\                      # Gap analysis reports (auto-created)
├── CAMBIOS\                       # Applied changes logs (auto-created)
├── VERIFICACIONES\                # Verification results (auto-created)
├── INFORMES\                      # Generated reports + history.json (auto-created)
├── LOGS\                          # Operational logs (auto-created)
├── common.psm1                    # Shared functions module
├── config.psd1                    # Configuration (auto-resolves paths)
└── Setup-SCT.ps1                  # Helper to organize downloaded SCT
```

## Prerequisites

- **Windows 10/11 or Windows Server 2016+** (PowerShell 5.1 built-in)
- **Administrator privileges** (required for hardening operations)
- **Microsoft Security Compliance Toolkit (SCT)** downloaded separately

## Quick Start

### 1. Download SCT
Download from Microsoft: https://www.microsoft.com/en-us/download/details.aspx?id=55319

Extract and place tools in the kit's `SCT\` folder:
```
Windows-Hardening-Kit\SCT\
├── PolicyAnalyzer\PolicyAnalyzer.exe
├── LGPO\LGPO.exe
├── SetObjectSecurity\SetObjectSecurity.exe
├── GPO2PolicyRules\GPO2PolicyRules.exe
└── Baselines\ (optional)
```
Or use `Setup-SCT.ps1` to help organize a downloaded SCT package.

### 2. Place Baselines
Put Microsoft baseline `.pol`/`.inf` files in:
```
SCT\BASELINES\Windows10\
SCT\BASELINES\Windows11\
SCT\BASELINES\Server2016\
SCT\BASELINES\Server2012\ (custom audit-only profile)
```

### 3. Run
**Option A: Double-click `Iniciar.bat`** (recommended - auto-elevates to Admin)

**Option B: PowerShell as Administrator**
```powershell
cd <kit-folder>\SCRIPTS
.\00-Inicio.ps1
```

On first run, if SCT is not in `.\SCT\`, you'll be prompted for the SCT path.

## Workflow

```
1. Identificar equipo        → Detect OS, domain status, admin rights
2. Backup local              → LGPO backup + registry + ACLs
3. Auditoria                 → secedit, auditpol, firewall, Defender, etc.
4. Analizar riesgos          → Policy Analyzer vs. Microsoft baselines
5. Comparar baselines        → Review available baselines
6. Aplicar Hardening         → Interactive selection, LGPO + registry
7. Verificar                 → Before/after diff + service/Defender checks
8. Generar informes          → HTML + CSV + history
9. Consultar historial       → View past runs
```

## Portability Details

All paths resolved at runtime relative to kit location:
- `config.psd1` → `OutputRoot = ''` (defaults to kit root)
- `common.psm1` → `Get-KitRoot()` / `Get-OutputPath 'SUBFOLDER'`
- SCT tools searched in order:
  1. `config.psd1` → `SCTPath`
  2. `$env:SCT_PATH`
  3. `.\SCT\` (kit-local, for USB portability)
  4. Common system locations (`C:\SCT`, `Program Files\Microsoft SCT`)

## Key Features

### Modular Design
- Each script is independent and can be run standalone
- Shared `common.psm1` module for logging, SCT wrappers, OS detection
- Easy to update individual components

### SCT Integration
- **Policy Analyzer**: Compares current GPO vs. Microsoft baselines
- **LGPO.exe**: Applies local policies (critical for non-domain machines)
- **SetObjectSecurity**: Manages ACLs on files, registry, services
- **GPO2PolicyRules**: Converts downloaded GPOs for analysis

### Safety First
- **No auto-apply**: Every change requires interactive confirmation
- **Dry-run mode**: `.\05-Hardening.ps1 -DryRun` to preview
- **Full backup**: Automatic pre-change backup via LGPO
- **Server 2012 protection**: Audit-only mode (no official baseline exists)

### Domain Awareness
- Detects domain-joined machines
- Warns that domain GPOs may override local LGPO policies
- Configurable via `config.psd1` → `DomainPrecedence`

## Configuration

Edit `config.psd1` (all paths relative to kit root):
```powershell
@{
    SCTPath           = ''           # Empty = auto-detect (.\SCT\, $env:SCT_PATH, system)
    BaselineProfile   = 'Auto'       # Auto-detect or force specific
    LogLevel          = 'Info'       # Debug, Info, Warn, Error
    OutputRoot        = ''           # Empty = kit root (portable)
    DomainPrecedence  = $true        # Warn on domain-joined
    Server2012Mode    = 'AuditOnly'  # No auto-apply for 2012
    HistoryRetention  = 90           # Days to keep history
    AutoElevate       = $true        # Auto re-launch as Admin (menu only)
    DryRunDefault     = $false       # Default dry-run for hardening
}
```

## Baseline Management

Place Microsoft baseline files in (relative to kit):
- `SCT\BASELINES\Windows10\` (`.pol` or `.inf` files)
- `SCT\BASELINES\Windows11\`
- `SCT\BASELINES\Server2016\`
- `SCT\BASELINES\Server2012\` (custom audit-only profile)

Or configure `SCTPath` in `config.psd1` to point to external baselines folder.

## Output Formats

| Report | Location | Description |
|--------|----------|-------------|
| HTML Report | `INFORMES\<timestamp>\report.html` | Executive + technical detail |
| JSON Master | `INFORMES\<timestamp>\report.json` | Complete data for automation |
| Gaps CSV | `INFORMES\<timestamp>\gaps-summary.csv` | All identified gaps |
| Changes CSV | `INFORMES\<timestamp>\changes-applied.csv` | Applied settings |
| Verification CSV | `INFORMES\<timestamp>\verification-results.csv` | Pass/fail per check |
| History | `INFORMES\history.json` | Rolling execution history |

## Server 2012 / 2012 R2 Special Handling

Microsoft does not provide current security baselines for Server 2012/2012R2. The kit:
- Detects Server 2012 automatically
- Enables **AuditOnly mode** (no auto-apply)
- Warns against importing Server 2016+ baselines
- Allows custom compatibility profiles in `SCT\BASELINES\Server2012\`

## Logging

All operations log to `LOGS\<module>-<date>.log` in JSON Lines format:
```json
{"timestamp":"2026-12-06T10:30:00.000Z","level":"Info","module":"05-Hardening","message":"Applied LockoutThreshold=5","context":{"setting":"LockoutThreshold","value":5}}
```

## Automation

While the menu is interactive, each script can be called directly:
```powershell
.\01-Backup-Local.ps1
.\03-Auditoria.ps1
.\04-Analisis.ps1
.\05-Hardening.ps1 -DryRun
.\06-Verificacion.ps1
.\07-Informe.ps1
```

## USB/Removable Drive Usage

1. Copy entire `Windows-Hardening-Kit` folder to USB drive
2. Place SCT tools in `SCT\` and baselines in `SCT\BASELINES\<OS>\`
3. On target machine, plug USB and double-click `Iniciar.bat`
4. All outputs (backups, reports, logs) stored on USB in kit folders

## Troubleshooting

| Issue | Resolution |
|-------|------------|
| "SCT path not configured" | Place SCT in `.\SCT\` or set `SCTPath` in `config.psd1` / `$env:SCT_PATH` |
| "LGPO.exe not found" | Verify `SCT\LGPO\LGPO.exe` exists |
| "Access denied" | Use `Iniciar.bat` or run PowerShell as Administrator |
| "Policy Analyzer failed" | Check baseline files exist in `SCT\BASELINES\<profile>\` |
| Domain GPOs override local | Expected behavior - use domain GPOs for domain machines |
| Scripts won't run | Ensure `ExecutionPolicy` allows scripts (Iniciar.bat uses Bypass) |

## License

Internal use only. Microsoft SCT tools subject to Microsoft license terms.

## References

- [Microsoft Security Compliance Toolkit](https://www.microsoft.com/en-us/download/details.aspx?id=55319)
- [Security Baselines](https://learn.microsoft.com/en-us/windows/security/threat-protection/windows-security-baselines)
- [LGPO Documentation](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/lgpo-exe)