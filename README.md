# SentinelPC

![Windows](https://img.shields.io/badge/OS-Windows%2010%2F11-0078D6?logo=windows&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencias-Cero%20(stdlib)-22c55e)
![License](https://img.shields.io/badge/Licencia-MIT-blue)

**SentinelPC** es una aplicación **100 % local, privada y sin dependencias externas** (solo biblioteca estándar de Python y APIs nativas Win32) para Windows 10 y 11 que te ayuda a responder rápidamente a cuatro preguntas clave cuando tu PC va lento o los ventiladores suenan demasiado:

1. **¿Qué está consumiendo mi memoria RAM y mi CPU?** (agrupado por programa o por PID individual).
2. **¿Qué programas se están ejecutando y cuáles son sospechosos?** (análisis heurístico, firma digital Authenticode, hash SHA-256 y enlace directo a VirusTotal).
3. **¿Qué aplicaciones se conectan a servidores externos, con qué frecuencia, quién las usa y a quién informan?** (proceso padre, editor, rDNS y clasificación de organizaciones como Google, Microsoft, AWS, Akamai, Cloudflare, NVIDIA, etc.).
4. **¿Qué métricas y telemetría de Windows están activas y cuáles puedo desactivar de forma segura y reversible?**

---

## Características principales

- **1. Memoria y CPU**: gráficos de barras en tiempo real de los mayores consumidores de RAM y CPU, alerta de uso elevado de ventiladores, búsqueda instantánea y vista agrupada por aplicación o por proceso (PID).
- **2. Programas y Seguridad**: motor heurístico que detecta suplantación de procesos de Windows (`svchost.exe` fuera de `System32`), ejecución desde carpetas de riesgo (`Temp`, `Users\Public`, `Descargas`), falta de firma digital, puertos asociados a mineros/RATs y estado de Windows Defender.
- **3. Conexiones Externas**: tabla de sockets TCP salientes hacia Internet (con filtro para ver también conexiones locales o en escucha).
- **4. Inicio de Windows**: auditoría de claves de Registro (`Run` / `RunOnce`) y carpetas de Inicio automático.
- **5. Métricas y Telemetría de Windows**:
  - Rastreo de frecuencia de llamadas externas por programa con botón **Investigar** (*¿quién lo usa?, ¿por qué?, ¿a quién informa?*).
  - Revisión de servicios (`DiagTrack`, `dmwappushservice`, `WerSvc`, `diagsvc`, `DPS`), políticas de Registro (`AllowTelemetry`, ID de publicidad, sugerencias, recopilación de escritura/texto) y tareas programadas de telemetría (`CompatTelRunner`, CEIP, etc.).
  - Desactivación **segura y reversible** (uno por uno o todas las recomendadas) con lista blanca estricta.
- **Panel lateral de detalles**: cálculo de **SHA-256**, consulta directa en **VirusTotal**, apertura de carpeta en el Explorador y cierre de procesos (protegiendo procesos críticos del sistema).

---

## Requisitos

- **Windows 10 / 11**
- **Python 3.10 o superior** (probado en Python 3.14). No necesita `pip install`.

---

## Instalación y uso

### 1. Clonar el repositorio
```powershell
git clone https://github.com/Karnak1973/sentinelpc.git
cd sentinelpc
```

### 2. Iniciar el panel web
Haz doble clic en **`iniciar.bat`** (recomendado: clic derecho → **Ejecutar como administrador** para inspeccionar todos los procesos y poder desactivar servicios/tareas de telemetría).

O desde terminal:
```powershell
python app.py
```
El panel se abrirá automáticamente en `http://127.0.0.1:8765`.

### 3. Modo consola (sin navegador)
```powershell
python app.py --cli-scan     # Diagnóstico rápido de RAM, CPU y alertas
python app.py --telemetry    # Chequeo de métricas y telemetría de Windows
```

### Opciones de línea de comandos
- `--port 9000`: selecciona otro puerto local (si está ocupado busca el siguiente libre).
- `--no-browser`: arranca el servidor sin abrir el navegador.

---

## Estructura del proyecto

```text
sentinelpc/
├── app.py                  # Servidor HTTP local (127.0.0.1) y modo CLI
├── iniciar.bat             # Lanzador rápido para Windows
├── scanner/
│   ├── win32_api.py        # Bindings directos Win32 via ctypes (RAM, CPU, procesos, TCP)
│   ├── security.py         # Heurística de riesgo, firmas Authenticode, SHA-256 y Defender
│   ├── telemetry.py        # Auditoría y optimización segura de telemetría de Windows
│   ├── network_intel.py    # Resolución rDNS, proceso padre e identificación de destinos
│   └── monitor.py          # Agregación por programa y cálculo de deltas de CPU
├── web/                    # Panel web oscuro 100 % offline (HTML/CSS/JS sin CDN)
├── tests/                  # Pruebas unitarias y smoke tests HTTP (unittest)
├── LICENSE                 # Licencia MIT
└── README.md
```

---

## Ejecutar pruebas

```powershell
python -m unittest discover -s tests -v
```

---

## Privacidad y aviso de seguridad

- SentinelPC escucha **exclusivamente en `127.0.0.1`**. Ningún archivo ni telemetría sale de tu PC (solo se consulta VirusTotal si tú abres manualmente el enlace del hash SHA-256).
- Esta herramienta realiza análisis **heurístico y de diagnóstico**: **complementa**, pero **no sustituye**, a Windows Defender ni a un antivirus actualizado.

---

## Licencia

Este proyecto se distribuye bajo la licencia **MIT**. Consulta el archivo [LICENSE](LICENSE) para más detalles.
