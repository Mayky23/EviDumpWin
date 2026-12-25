# Changelog

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/).

## [5.2] - 2026-12-25

### Añadido
- `-Verificar <carpeta>`: comprueba un caso con su manifiesto SHA-256 y avisa de ficheros modificados, borrados o añadidos.
- Se siguen las carpetas de usuario movidas, por ejemplo el Escritorio en OneDrive. Antes salían vacías.
- Pruebas en `tests/`.

### Corregido
- Los inicios de sesión y otros eventos muy frecuentes ya no agotan el límite de eventos clave. Podían dejar fuera cuentas creadas o el borrado del log de Seguridad.
- Dos ficheros que acababan con el mismo nombre al copiarse (`a b.lnk` y `a_b.lnk`) ya no se pisan, y los nombres muy largos conservan la extensión.
- La fecha de último acceso se anota antes de copiar el fichero, no después.
- El consumidor WMI que trae Windows (`SCM Event Log Consumer`) ya no sale como indicador de severidad alta.
- Un registro sin eventos ya no genera avisos en Windows en otros idiomas.

## [5.1] - 2026-10-01

Este archivo empieza en la versión 5.1. Qué incluye:

- Recolector forense en vivo `EviDumpWin.ps1` para Windows con asistente interactivo.
- Adquisición por orden de volatilidad e informes en JSON, CSV, PDF y HTML.
- Copia de ficheros bloqueados vía shadow copy, exportación de hives y análisis de artefactos de registro.
- Timeline consolidado en UTC, indicadores a revisar y manifiesto SHA-256 del caso.
- Perfiles de adquisición Rápido, Completo y Pro.

## Versiones anteriores

Sus cambios están en el [historial de commits](https://github.com/Mayky23/EviDumpWin/commits/main).

| Versión | Fecha |
| --- | --- |
| 5.0 | 2026-10-01 |
| 4.0 | 2026-04-08 |
| 3.0 | 2025-02-04 |
| 2.0 | 2025-02-04 |
| 1.0.1 | 2025-01-10 |
| 1.0 | 2025-01-10 |

[5.2]: https://github.com/Mayky23/EviDumpWin/releases/tag/v5.2.0
[5.1]: https://github.com/Mayky23/EviDumpWin/releases/tag/v5.1.0
