# SentinelPC

**SentinelPC** es una aplicación local y sin dependencias externas (usa únicamente la biblioteca estándar de Python y APIs nativas de Windows) para ayudarte a diagnosticar:

1. **Qué programas y archivos están consumiendo la memoria RAM y la CPU** (causa habitual de ventiladores acelerados y lentitud).
2. **Qué programas se están ejecutando y cuáles presentan señales sospechosas** (sin firma digital, rutas temporales, posible suplantación de procesos de Windows, palabras clave de mineros/RATs, conexiones externas inesperadas o persistencia en el inicio).
3. **Qué conexiones TCP externas mantiene abiertas cada programa**.
4. **Qué programas están configurados para arrancarse automáticamente con Windows**.

## Requisitos

- Windows 10 / 11
- Python 3.10 o superior (probado en Python 3.14). No requiere instalar paquetes con `pip`.

## Inicio rápido

### Opción 1: Doble clic
Haz doble clic en **`iniciar.bat`**. Se abrirá un panel web local y privado en tu navegador (`http://127.0.0.1:8765`).

> **Consejo:** Para ver rutas, memoria y conexiones de *todos* los procesos del sistema (y poder cerrar procesos protegidos), haz clic derecho en `iniciar.bat` → **Ejecutar como administrador**.

### Opción 2: Desde la terminal
```powershell
python app.py
```

### Escaneo rápido en consola (sin navegador)
```powershell
python app.py --cli-scan
python app.py --telemetry
```

### Otras opciones
- `--port 9000`: cambia el puerto local (si está ocupado, busca automáticamente el siguiente libre).
- `--no-browser`: inicia el servidor sin abrir el navegador.

## Qué muestra cada pestaña

1. **Memoria y CPU**: gráficos de barras de los mayores consumidores de RAM y CPU, con vista agrupada por programa o por proceso individual (PID).
2. **Programas y Seguridad**: filtros rápidos (*Sospechosos y Revisar*, *Sin firma digital*, *Rutas temporales / AppData*, *Con red externa*), puntuación heurística con motivos en español y estado de Windows Defender.
3. **Conexiones Externas**: tabla de conexiones TCP salientes hacia Internet (con opción de ver también conexiones locales/en escucha).
4. **Inicio de Windows**: entradas de Registro (`Run` / `RunOnce`) y carpetas de Inicio automático, marcando rutas o scripts sospechosos.
5. **Métricas y Telemetría** (también accesible desde el botón superior **Chequear métricas Windows**):
   - Lista los programas que realizan llamadas a servidores externos, su **frecuencia** (baja/media/alta a lo largo de los escaneos) y una explicación en español de **por qué** se conectan.
   - Revisa servicios (`DiagTrack`, `dmwappushservice`, `WerSvc`, etc.), políticas del Registro (telemetría, ID de publicidad, sugerencias, recopilación de texto/escritura) y tareas programadas de telemetría (`CompatTelRunner`, CEIP, etc.).
   - Permite **desactivar** métricas innecesarias (una por una o todas las recomendadas) y **restaurarlas** cuando quieras. Los cambios a nivel de sistema requieren ejecutar `iniciar.bat` como Administrador.

Al hacer clic en cualquier programa o proceso se abre el panel lateral de detalles, desde donde puedes:
- Calcular su **hash SHA-256** y abrir el enlace directo para comprobarlo en **VirusTotal**.
- **Abrir la carpeta** donde se encuentra el archivo ejecutable en el Explorador de Windows.
- **Finalizar el proceso** (con confirmación previa; los procesos críticos del sistema están protegidos).

## Notas de seguridad

- El servidor escucha **exclusivamente** en `127.0.0.1` (tu propio equipo). Ningún dato sale de tu ordenador salvo que tú pulses manualmente el enlace de VirusTotal.
- SentinelPC realiza un análisis **heurístico** (señales de riesgo) y **complementa**, pero **no sustituye**, a Windows Defender ni a un antivirus actualizado.
