# Guía de Remediación y Hardening

[English](REMEDIATION.md) · [Español](REMEDIATION.es.md)

---

Este documento detalla las soluciones técnicas para mitigar y erradicar las vulnerabilidades analizadas en despliegues PHP.

## 1. Aplicación de Parches

Actualice de inmediato a una versión oficial corregida (corte al `2026-11-22`):

| Rama PHP | Versión Corregida (`CVE-2026-109618/109619`) | Última Versión Corregida (`+ CVE-2026-115560` y ola `2026-11-19`) |
|---|---|---|
| 8.2 | 8.2.35 (`2026-10-21`) | **8.2.36** (`2026-11-19`) |
| 8.3 | 8.3.36 (`2026-10-21`) | **8.3.37** (`2026-11-19`) |
| 8.4 | 8.4.27 (`2026-10-21`) | **8.4.28** (`2026-11-19`) |
| 8.5 | 8.5.12 (`2026-10-21`) | **8.5.13** (`2026-11-19`) |
| 8.6 | — | **8.6.0** (`2026-11-20`) |

El parche de emergencia del `2026-10-21` (`8.2.35 / 8.3.36 / 8.4.27 / 8.5.12`) resuelve la clase de OOM y corrupción de estado (`CVE-2026-109618` / `CVE-2026-109619`). Las versiones del `2026-11-19 / 2026-11-20` (`8.2.36 / 8.3.37 / 8.4.28 / 8.5.13 / 8.6.0`) corrigen además `CVE-2026-115560` (`GHSA-658j-r8rw-q6mx`, CVSS v4.0 `9.2 CRITICAL`) y ~14 CVEs de la segunda ola. No corrigen por sí solas las cadenas a nivel aplicativo (y el PR `#22113` de `php-src` cerró sin merge el `2026-11-14`), que siguen requiriendo controles de configuración (secciones 2 y 3).

### Avisos de distribuciones (verificado el `2026-11-22`)

- **Debian**: `DSA-6574-1` (`CVE-2026-109618/109619`) y `DSA-6641-1` (`CVE-2026-115560`) registrados para `php8.2` y `php8.4`.
- **Ubuntu**: `USN-8948-1` y `USN-8948-2` (`2026-10-21`) cubren `CVE-2026-109618/109619` (`php8.1/8.3/8.5` y ESM `5..7.4`); los paquetes para `CVE-2026-115560` siguen en `needs-triage` sin USN publicado al `2026-11-22` (mantener `session.upload_progress.enabled=0` hasta recibir paquete).
- **Red Hat**: `RHSB-2026-013` rastrea `109618/109619`; `CVE-2026-115560` figura como `Critical` (`2026-11-19`), con RHEL 9/10 afectados y RHEL <=8.0 mitigado al deshabilitar upload progress.

### Verificación del Parche

```bash
php -v
php -i | grep -E 'memory_limit|post_max_size|session.upload_progress'
```

En compilaciones desde código fuente, confirme que `ext/session/session.c` incorpora los cambios de 8.4.27:
- Reinicio temprano de variables globales de petición.
- `PS(in_rfc1867_update)` y `php_session_unserialize_init()` restringidos a clases incompletas.
- Salvaguarda `PG(modules_activated)` en el callback rfc1867.
- Limpieza de `_SESSION` tras la actualización de progreso de carga.

Ejecute la verificación de control descrita en `EVIDENCE.md`: el generador de peticiones que causa abortos en 8.4.26 no debe generar ningún `zend_mm_heap corrupted` ni señales de aborto en 8.4.27.

---

## 2. Hardening de Configuración (`php.ini`)

El parche oficial es el control primario obligatorio. Las siguientes directivas reducen la superficie de ataque y bloquean las cadenas a nivel de petición:

| Control | Riesgo que Mitiga | Consideraciones Operativas |
|---|---|---|
| `session.use_strict_mode=1` | Rechaza IDs de sesión no inicializados; bloquea la variante con SID fijo de la Cadena A | Compatible con manejadores de archivos y Redis (`phpredis`); validar flujos de login |
| `session.use_only_cookies=1` | Evita que IDs de sesión viajen en URL o POST en flujos normales | No es suficiente por sí solo para upload progress (el PR #22113, la guardia faltante, cerró sin merge el `2026-11-14`; mantener `session.use_strict_mode=1`) |
| `session.upload_progress.enabled=0` | Elimina la primitiva de escritura en sesión durante cargas multipart | Deshabilitar si la aplicación no requiere barras de progreso nativas |
| `session.upload_progress.cleanup=1` | Elimina datos de progreso al finalizar la petición | Valor por defecto; reduce la ventana de carrera en Cadena A |
| Límites de cuerpo y buffering | Dificulta la saturación de workers y el emparejamiento para OOM | Balancear con límites legítimos de subida |
| Reglas en WAF / Proxy Inverso | Bloquea firmas multipart conocidas y ráfagas abusivas de peticiones chunked | Defensa en profundidad; no sustituye al parche |

Configuración recomendada de hardening:

```ini
session.use_strict_mode = 1
session.use_only_cookies = 1
session.upload_progress.enabled = 0   ; si no se requiere seguimiento de subidas
; o en caso de requerirse obligatoriamente:
; session.upload_progress.enabled = 1
; session.upload_progress.cleanup = 1
```

---

## 3. Controles a Nivel Aplicativo y de Servidor Web

- **Mitigación de LFI**: Audite llamadas dinámicas a `include`, `require` o `include_once` que reciban rutas del usuario. Sin LFI, la Cadena A queda limitada a una escritura local huérfana en `/tmp/sessions/`.
- **Enmascaramiento de Errores**: Mantenga `display_errors = Off` y `display_startup_errors = Off` en todos los entornos de producción para evitar la divulgación de punteros y rutas en cabeceras o cuerpo HTTP.
- **Configuración de Apache**: En despliegues con `mod_php`, configure `LimitRequestBody` de forma explícita para evitar que peticiones chunked sobrepasen los límites de memoria antes del procesamiento aplicativo.
- **Configuración de Nginx**: Asegure `client_max_body_size` en proxies reversos para que las peticiones que excedan la cuota sean rechazadas con HTTP 413 a nivel del proxy.
