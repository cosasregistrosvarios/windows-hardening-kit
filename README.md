Windows Hardening Kit

Marco unificado y portátil de endurecimiento (hardening) y auditoría para Windows, que integra las herramientas oficiales de Microsoft Security Compliance Toolkit (SCT) para aplicar configuraciones de seguridad consistentes y auditables en Windows 10, Windows 11 y Windows Server (2016 / 2019 / 2022 / 2025).
100 % Portátil — Se ejecuta desde cualquier ubicación (memoria USB, recurso compartido de red o carpeta local) sin necesidad de instalación ni conexión a internet.

Arquitectura del proyecto

text
Windows-Hardening-Kit/
├── Iniciar.bat                    # Lanzador principal (solicita permisos de Administrador y abre el menú)
├── SCT\                           # Herramientas Microsoft SCT (colocar aquí para modo portátil)
│   ├── PolicyAnalyzer\
│   ├── LGPO\
│   ├── SetObjectSecurity\
│   ├── GPO2PolicyRules\
│   └── BASELINES\                 # Líneas base de seguridad oficiales por versión de SO + Edge/M365
│       ├── Windows10\
│       ├── Windows11\
│       ├── Server2016\
│       ├── Server2019\
│       ├── Server2022\
│       └── Server2025\
├── SCRIPTS\                       # Módulos de ejecución (compatibles con PowerShell 5.1)
│   ├── 00-Inicio.ps1             # Menú interactivo principal con indicador persistente DryRun
│   ├── 01-Backup-Local.ps1       # Copia de seguridad (GPO local via LGPO /b, secedit, registro, ACLs)
│   ├── 02-Inventario.ps1         # Recopilación de inventario del sistema y rol (Workstation/Server/DC)
│   ├── 03-Auditoria.ps1          # Auditoría de seguridad (secedit, auditpol, firewall, Defender, UAC, SMB)
│   ├── 04-Analisis.ps1           # Análisis de brechas mediante LGPO.exe /b + parseo directo multi-GUID
│   ├── 05-Hardening.ps1          # Aplicación íntegra de baselines (344+ ajustes) vía LGPO.exe /g
│   ├── 06-Verificacion.ps1       # Verificación posterior a la aplicación de cambios
│   ├── 07-Informe.ps1            # Generación de informes ejecutivos e historial
│   ├── 08-Restaurar.ps1          # Restauración y reversión completa (GPO + secedit + manifest)
│   └── Verificar-Hardening.ps1   # Auditoría técnica automatizada ([PASS]/[FAIL] por categoría)
├── BACKUP-LOCAL\                  # Copias de seguridad con marca de tiempo (creación automática)
├── AUDITORIAS\                    # Resultados de auditorías (creación automática)
├── ANALISIS\                      # Informes de análisis de brechas JSON/CSV (creación automática)
├── CAMBIOS\                       # Registros de cambios aplicados y manifest.json (creación automática)
├── VERIFICACIONES\                # Resultados de verificación (creación automática)
├── INFORMES\                      # Informes generados + history.json (creación automática)
├── LOGS\                          # Registros operativos en formato JSON Lines (creación automática)
├── common.psm1                    # Módulo compartido (wrappers LGPO, parsers INF/POL/CSV, detección SO/Rol)
├── config.psd1                    # Archivo de configuración central (rutas, perfiles SO, DryRunDefault)
└── Setup-SCT.ps1                  # Asistente para organizar el paquete SCT descargado
Usa el código con precaución.

Requisitos previos

• Windows 10, Windows 11 o Windows Server 2016 / 2019 / 2022 / 2025 (con PowerShell 5.1 integrado).
• Privilegios de Administrador (necesarios para auditar, aplicar y restaurar directivas).
• Microsoft Security Compliance Toolkit (SCT) descargado por separado.

Inicio rápido


1. Descargar SCT

Descarga el paquete oficial desde Microsoft: https://www.microsoft.com/en-us/download/details.aspx?id=55319
Extrae los archivos y coloca los ejecutables dentro de la carpeta SCT\ del kit:
Mostrar código
Descargar SVG del diagrama
También puedes utilizar Setup-SCT.ps1 para organizar automáticamente un paquete SCT descargado.

2. Colocar las líneas base (SO + Edge + Microsoft 365)

Copia las carpetas de directivas GPO de Microsoft (carpetas {GUID} y manifest.xml) en su carpeta correspondiente dentro de SCT\BASELINES\:
text
SCT\BASELINES\Windows10\
SCT\BASELINES\Windows11\
SCT\BASELINES\Server2016\
SCT\BASELINES\Server2019\
SCT\BASELINES\Server2022\
SCT\BASELINES\Server2025\
Usa el código con precaución.
Nota: El kit valida estrictamente que exista una baseline válida para el SO detectado antes de continuar (sin fallbacks silenciosos a versiones antiguas). Además, detecta automáticamente el rol del equipo (Workgroup / Member Server vs Domain Controller) y filtra las carpetas {GUID} que no correspondan al rol actual.
(Opcional) Para evaluar y endurecer también Microsoft Edge y Microsoft 365 Apps, copia únicamente sus carpetas {GUID} (sin sobrescribir el manifest.xml del sistema operativo) dentro de la carpeta del SO correspondiente.

3. Ejecución

Opción A: Doble clic en Iniciar.bat (recomendado — eleva permisos a Administrador automáticamente).
Opción B: PowerShell como Administrador
powershell
Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force
cd <carpeta-del-kit>\SCRIPTS
.\00-Inicio.ps1
Usa el código con precaución.

Flujo de trabajo

text
 1. Identificar equipo            → Detecta versión exacta de Windows (incl. Server 2025), rol y permisos
 2. Backup local de configuración → Copia completa de GPO local (LGPO /b) + secedit + ACLs + manifest
 3. Auditoría de seguridad        → Analiza secedit, auditpol, firewall, Defender, UAC, SMB y PowerShell
 4. Analizar riesgos con SCT      → Exporta GPO actual (LGPO /b) y compara todas las {GUID} aplicables
 5. Comparar Security Baselines   → Muestra las líneas base configuradas y disponibles en el kit
 6. Aplicar Hardening             → Respeta DryRunDefault e importa las GPOs oficiales vía LGPO.exe /g
 7. Verificar configuración       → Comprobación antes/después de directivas y servicios críticos
 8. Generar informes              → Reporte ejecutivo en HTML + JSON + CSV + historial
 9. Consultar historial           → Muestra el registro histórico de ejecuciones
10. Restaurar backup local        → Revierte la GPO local (LGPO /g), secedit y claves residuales
11. Verificar hardening (auditoría)→ Ejecuta Verificar-Hardening.ps1 con validación [PASS]/[FAIL]
 0. Salir                         → Cierra la sesión limpiamente
Usa el código con precaución.

Detalles de portabilidad

Todas las rutas se resuelven dinámicamente en tiempo de ejecución de forma relativa a la ubicación del kit:
• config.psd1 → OutputRoot = '' (apunta por defecto a la raíz del kit).
• common.psm1 → Get-KitRoot() / Get-OutputPath 'SUBCARPETA'.
• Búsqueda automática de herramientas SCT por orden de prioridad:
	1. config.psd1 → SCTPath
	2. Variable de entorno $env:SCT_PATH
	3. .\SCT\ (carpeta local del kit, ideal para memorias USB)
	4. Rutas habituales del sistema (C:\SCT, Archivos de programa\Microsoft SCT)

Características principales


Diseño modular y compatibilidad PowerShell 5.1

• Cada script es independiente y puede ejecutarse por separado.
• Módulo común common.psm1 para registro de eventos, envoltorios LGPO.exe, parseo nativo de GptTmpl.inf / registry.pol / audit.csv y detección de sistema operativo y rol.
• Compatible al 100 % con Windows PowerShell 5.1 (codificación UTF-8 con BOM).

Integración nativa con LGPO.exe (344+ ajustes)

• Aplicación completa de Baselines: En lugar de aplicar subconjuntos manuales, 05-Hardening.ps1 importa íntegramente todas las carpetas {GUID} aplicables de la baseline oficial de Microsoft mediante LGPO.exe /g.
• Directivas de cuentas locales reales: Las políticas de contraseña, bloqueo de cuentas y auditoría se aplican exclusivamente mediante GptTmpl.inf y audit.csv (sin escrituras erróneas en claves de Netlogon o Lsa).
• Análisis de brechas sin dependencias gráficas: 04-Analisis.ps1 exporta el estado actual mediante LGPO.exe /b y compara programáticamente todos los archivos de políticas frente a la baseline oficial.

Seguridad ante todo

• Modo simulacro (DryRun) unificado: Configurado centralmente en config.psd1 (DryRunDefault = $true por defecto). El menú principal muestra de forma permanente si el kit está en [MODO SIMULACRO - SIN CAMBIOS] o [MODO REAL - APLICARÁ CAMBIOS], y las funciones modificadoras implementan SupportsShouldProcess (-WhatIf).
• Copia de seguridad obligatoria y reversión completa: Antes de aplicar cambios en modo real se genera un respaldo previo con LGPO.exe /b y un manifiesto JSON. La Opción 10 (08-Restaurar.ps1) restaura cada carpeta {GUID} del backup, reaplica secedit y limpia posibles claves residuales.
• Auditoría automatizada (Verificar-Hardening.ps1): Comprueba en 5 bloques con salida [PASS] / [FAIL] la sintaxis de LGPO.exe, las políticas de cuenta en la SAM local (net accounts), el conteo real de directivas aplicadas, el control DryRun y la integridad de backups.

Detección de dominio (Active Directory) y rol

• Detecta automáticamente si el equipo está unido a un dominio y su DomainRole (Workstation, MemberServer o DomainController).
• Advierte cuando las GPO de dominio pueden sobrescribir las directivas locales aplicadas por LGPO (DomainPrecedence = $true).

Configuración

Edita config.psd1 (todas las rutas son relativas a la raíz del kit):
powershell
@{
    SCTPath            = ''           # Vacío = autodetección (.\SCT\, $env:SCT_PATH, sistema)
    BaselinePaths      = @{
        Windows10  = 'Windows10'
        Windows11  = 'Windows11'
        Server2016 = 'Server2016'
        Server2019 = 'Server2019'
        Server2022 = 'Server2022'
        Server2025 = 'Server2025'
    }
    BaselineValidation = $true        # Exigir baseline válida para el SO detectado
Usa el código con precaución.