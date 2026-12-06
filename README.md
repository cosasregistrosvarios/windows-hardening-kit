# Windows Hardening Kit

Marco unificado y portátil de endurecimiento (hardening) y auditoría para **Windows**, que integra las herramientas oficiales de **Microsoft Security Compliance Toolkit (SCT)** para aplicar configuraciones de seguridad consistentes y auditables en Windows 10, Windows 11 y Windows Server.

**100 % Portátil** — Se ejecuta desde cualquier ubicación (memoria USB, recurso compartido de red o carpeta local) sin necesidad de instalación ni conexión a internet.

## Arquitectura del proyecto

```text
Windows-Hardening-Kit/
├── Iniciar.bat                    # Lanzador principal (solicita permisos de Administrador y abre el menú)
├── SCT\                           # Herramientas Microsoft SCT (colocar aquí para modo portátil)
│   ├── PolicyAnalyzer\
│   ├── LGPO\
│   ├── SetObjectSecurity\
│   ├── GPO2PolicyRules\
│   └── BASELINES\                 # Líneas base de seguridad por versión de SO + Edge/M365
│       ├── Windows10\
│       ├── Windows11\
│       ├── Server2012\
│       └── Server2016\
├── SCRIPTS\                       # Módulos de ejecución
│   ├── 00-Inicio.ps1             # Menú interactivo principal
│   ├── 01-Backup-Local.ps1       # Copia de seguridad (GPO local, registro, secedit, ACLs)
│   ├── 02-Inventario.ps1         # Recopilación de inventario del sistema
│   ├── 03-Auditoria.ps1          # Auditoría de seguridad (secedit, auditpol, firewall, Defender, UAC, SMB)
│   ├── 04-Analisis.ps1           # Análisis de brechas frente a las líneas base oficiales
│   ├── 05-Hardening.ps1          # Aplicación interactiva del endurecimiento seleccionado
│   ├── 06-Verificacion.ps1       # Verificación posterior a la aplicación de cambios
│   ├── 07-Informe.ps1            # Generación de informes ejecutivos e historial
│   └── 08-Restaurar.ps1          # Restauración y reversión desde copias de seguridad locales
├── BACKUP-LOCAL\                  # Copias de seguridad con marca de tiempo (creación automática)
├── AUDITORIAS\                    # Resultados de auditorías (creación automática)
├── ANALISIS\                      # Informes de análisis de brechas (creación automática)
├── CAMBIOS\                       # Registros de cambios aplicados (creación automática)
├── VERIFICACIONES\                # Resultados de verificación (creación automática)
├── INFORMES\                      # Informes generados + history.json (creación automática)
├── LOGS\                          # Registros operativos en formato JSON Lines (creación automática)
├── common.psm1                    # Módulo compartido de funciones y wrappers SCT
├── config.psd1                    # Archivo de configuración (resolución automática de rutas)
└── Setup-SCT.ps1                  # Asistente para organizar el paquete SCT descargado
```

## Requisitos previos

- **Windows 10/11 o Windows Server 2016+** (con PowerShell 5.1 integrado).
- **Privilegios de Administrador** (necesarios para auditar, aplicar y restaurar directivas).
- **Microsoft Security Compliance Toolkit (SCT)** descargado por separado.

## Inicio rápido

### 1. Descargar SCT
Descarga el paquete oficial desde Microsoft: https://www.microsoft.com/en-us/download/details.aspx?id=55319

Extrae los archivos y coloca los ejecutables dentro de la carpeta `SCT\` del kit:
```text
Windows-Hardening-Kit\SCT\
├── PolicyAnalyzer\PolicyAnalyzer.exe
├── LGPO\LGPO.exe
├── SetObjectSecurity\SetObjectSecurity.exe
├── GPO2PolicyRules\GPO2PolicyRules.exe
└── BASELINES\
```
También puedes utilizar `Setup-SCT.ps1` para organizar automáticamente un paquete SCT descargado.

### 2. Colocar las líneas base (SO + Edge + Microsoft 365)
Copia las carpetas de directivas GPO de Microsoft (carpetas `{GUID}` y `manifest.xml`) en su carpeta correspondiente dentro de `SCT\BASELINES\`:
```text
SCT\BASELINES\Windows10\
SCT\BASELINES\Windows11\
SCT\BASELINES\Server2016\
SCT\BASELINES\Server2012\ (perfil personalizado de solo auditoría)
```
*(Opcional)* Para evaluar y endurecer también **Microsoft Edge** y **Microsoft 365 Apps**, copia únicamente sus carpetas `{GUID}` (sin sobrescribir el `manifest.xml` del sistema operativo) dentro de `SCT\BASELINES\Windows10\` y `SCT\BASELINES\Windows11\`.

### 3. Ejecución
**Opción A: Doble clic en `Iniciar.bat`** (recomendado — eleva permisos a Administrador automáticamente).

**Opción B: PowerShell como Administrador**
```powershell
cd <carpeta-del-kit>\SCRIPTS
.\00-Inicio.ps1
```

En la primera ejecución, si las herramientas SCT no están dentro de `.\SCT\`, el asistente solicitará la ruta donde se encuentren.

## Flujo de trabajo

```text
1. Identificar equipo           → Detecta versión de Windows, dominio y permisos de Administrador
2. Backup local de configuración → Copia completa de GPO local + secedit + registro + ACLs
3. Auditoría de seguridad        → Analiza secedit, auditpol, firewall, Defender, UAC, SMB y PowerShell
4. Analizar riesgos con SCT      → Compara con Policy Analyzer frente a baselines (cierre automático de GUI)
5. Comparar Security Baselines   → Muestra las líneas base disponibles en el kit
6. Aplicar Hardening             → Selección interactiva y aplicación mediante LGPO y registro
7. Verificar configuración       → Comprobación antes/después de directivas y servicios críticos
8. Generar informes              → Reporte ejecutivo en HTML + JSON + CSV + historial
9. Consultar historial           → Muestra el registro histórico de ejecuciones
10. Restaurar backup local       → Revierte la GPO local y políticas de seguridad desde un backup previo
0. Salir                         → Cierra la sesión limpiamente
```

## Detalles de portabilidad

Todas las rutas se resuelven dinámicamente en tiempo de ejecución de forma relativa a la ubicación del kit:
- `config.psd1` → `OutputRoot = ''` (apunta por defecto a la raíz del kit).
- `common.psm1` → `Get-KitRoot()` / `Get-OutputPath 'SUBCARPETA'`.
- Búsqueda automática de herramientas SCT por orden de prioridad:
  1. `config.psd1` → `SCTPath`
  2. Variable de entorno `$env:SCT_PATH`
  3. `.\SCT\` (carpeta local del kit, ideal para memorias USB)
  4. Rutas habituales del sistema (`C:\SCT`, `Archivos de programa\Microsoft SCT`)

## Características principales

### Diseño modular
- Cada script es independiente y puede ejecutarse por separado.
- Módulo común `common.psm1` para registro de eventos, envoltorios SCT y detección de sistema operativo.
- Fácil de mantener, ampliar y actualizar por componentes.

### Integración con SCT
- **Policy Analyzer:** Compara las políticas locales actuales frente a las líneas base oficiales de Microsoft y cierra sus ventanas gráficas automáticamente al finalizar.
- **LGPO.exe:** Exporta, aplica y restaura directivas de grupo locales (fundamental en equipos fuera de dominio).
- **SetObjectSecurity:** Gestiona permisos ACL sobre archivos, registro y servicios.
- **GPO2PolicyRules:** Convierte directivas GPO descargadas para su análisis.

### Seguridad ante todo
- **Sin aplicación automática:** Cualquier cambio requiere confirmación explícita del usuario.
- **Modo simulacro (Dry-Run):** Ejecuta `.\05-Hardening.ps1 -DryRun` para previsualizar cambios sin modificar el equipo.
- **Copia de seguridad y reversión completa:** Respaldo previo mediante LGPO/secedit y restauración guiada desde la Opción 10 (`08-Restaurar.ps1`).
- **Protección para Windows Server 2012:** Modo de solo auditoría (`AuditOnly`) al no existir una línea base vigente de Microsoft.

### Detección de dominio (Active Directory)
- Detecta automáticamente si el equipo está unido a un dominio.
- Advierte cuando las GPO de dominio pueden sobrescribir las directivas locales aplicadas por LGPO.
- Configurable mediante `config.psd1` → `DomainPrecedence`.

## Configuración

Edita `config.psd1` (todas las rutas son relativas a la raíz del kit):
```powershell
@{
    SCTPath           = ''           # Vacío = autodetección (.\SCT\, $env:SCT_PATH, sistema)
    BaselineProfile   = 'Auto'       # Autodetección o forzar perfil específico
    LogLevel          = 'Info'       # Debug, Info, Warn, Error
    OutputRoot        = ''           # Vacío = raíz del kit (portable)
    DomainPrecedence  = $true        # Advertir en equipos unidos a dominio
    Server2012Mode    = 'AuditOnly'  # Sin aplicación automática en Server 2012
    HistoryRetention  = 90           # Días de retención del historial
    AutoElevate       = $true        # Re-lanzar como Administrador automáticamente
    DryRunDefault     = $false       # Modo simulacro por defecto para hardening
}
```

## Gestión de líneas base (Baselines)

Coloca los archivos de líneas base de Microsoft en sus carpetas correspondientes:
- `SCT\BASELINES\Windows10\` (carpetas `{GUID}` de Windows 10 + Edge + Microsoft 365)
- `SCT\BASELINES\Windows11\` (carpetas `{GUID}` de Windows 11 + Edge + Microsoft 365)
- `SCT\BASELINES\Server2016\`
- `SCT\BASELINES\Server2012\` (perfil personalizado de solo auditoría)

También puedes definir una ruta externa en `SCTPath` dentro de `config.psd1`.

## Formatos de salida

| Informe | Ubicación | Descripción |
|---------|-----------|-------------|
| Informe HTML | `INFORMES\<timestamp>\report.html` | Resumen ejecutivo y detalle técnico completo |
| JSON Maestro | `INFORMES\<timestamp>\report.json` | Datos estructurados para automatización |
| Brechas CSV | `INFORMES\<timestamp>\gaps-summary.csv` | Listado de todas las brechas detectadas |
| Cambios CSV | `INFORMES\<timestamp>\changes-applied.csv` | Configuraciones aplicadas |
| Verificación CSV | `INFORMES\<timestamp>\verification-results.csv` | Resultado correcto/fallido por cada control |
| Historial | `INFORMES\history.json` | Historial acumulativo de ejecuciones |



Tratamiento especial para Server 2012 / 2012 R2

Microsoft ya no publica líneas base actualizadas para Server 2012/2012 R2. Por seguridad, el kit:
• Detecta Server 2012 automáticamente.
• Activa el modo solo auditoría (AuditOnly) evitando modificaciones automáticas.
• Advierte contra la importación de líneas base de Server 2016 o superiores.
• Permite perfiles personalizados compatibles en SCT\BASELINES\Server2012\.

Registro de eventos (Logging)

Todas las operaciones se registran en LOGS\<modulo>-<fecha>.log en formato JSON Lines:
json {"timestamp":"2026-12-06T10:30:00.000Z","level":"Info","module":"05-Hardening","message":"Applied LockoutThreshold=5","context":{"setting":"LockoutThreshold","value":5}} 

Automatización desde consola

Aunque el menú principal es interactivo, cada módulo puede invocarse directamente desde PowerShell:
powershell .\01-Backup-Local.ps1 .\03-Auditoria.ps1 .\04-Analisis.ps1 .\05-Hardening.ps1 -DryRun .\06-Verificacion.ps1 .\07-Informe.ps1 .\08-Restaurar.ps1 

Uso desde memoria USB o unidad extraíble

1. Copia la carpeta completa Windows-Hardening-Kit a la memoria USB.
2. Coloca las herramientas SCT en SCT\ y las líneas base en SCT\BASELINES\<SO>\.
3. En el equipo destino, conecta el USB y haz doble clic en Iniciar.bat.
4. Todos los resultados (backups, informes y logs) se guardarán dentro de las carpetas del kit en el propio USB.

Solución de problemas


Problema	Solución
"SCT path not configured"	Coloca SCT en .\SCT\ o define SCTPath en config.psd1 / $env:SCT_PATH
"LGPO.exe not found"	Comprueba que existe SCT\LGPO\LGPO.exe
"Acceso denegado"	Ejecuta Iniciar.bat o abre PowerShell como Administrador
"Policy Analyzer failed"	Verifica que existan archivos de línea base en SCT\BASELINES\<perfil>\
Las GPO de dominio sobrescriben las locales	Comportamiento esperado de Active Directory; aplica las directivas a nivel de dominio
Los scripts no se ejecutan	Asegúrate de que la directiva de ejecución lo permite (Iniciar.bat usa -ExecutionPolicy Bypass) o desbloquea los archivos con Unblock-File


Licencia y aviso legal

Para uso interno y auditoría autorizada. Las herramientas de Microsoft Security Compliance Toolkit están sujetas a los términos de licencia de Microsoft. Realiza siempre una copia de seguridad (Opción 2) antes de aplicar cambios en entornos de producción.

Referencias

• Microsoft Security Compliance Toolkit
• Documentación oficial de Security Baselines
• Documentación de LGPO.exe
