# Matriz de Cobertura y Verificación

[English](COVERAGE.md) · [Español](COVERAGE.es.md)

---

## Estado de parches (verificado el 2026-11-22)

- **Las últimas versiones estables son 8.2.36, 8.3.37, 8.4.28, 8.5.13** (anunciadas el 19 nov,
  tags/releases en GitHub el 21 nov) **y 8.6.0** (20 nov), que reemplazan los releases de
  emergencia del 21 oct (`8.2.35 / 8.3.36 / 8.4.27 / 8.5.12`). Incluyen la corrección de
  `CVE-2026-115560` y ~14 CVEs nuevos de la segunda ola del 19 nov. Las mediciones de laboratorio
  en §§1–5 se ejecutaron sobre `8.4.21`, `8.4.26`, `8.4.27`, `8.5.12`, `8.3.36` y `8.2.35`; las
  versiones de noviembre no fueron re-ejecutadas en laboratorio.
- **CVE-2026-115560 (`GHSA-658j-r8rw-q6mx`) ya cuenta con parche estable y publicación oficial.**
  Publicado el `2026-11-19` (`14:42Z` MITRE / `15:17Z` NVD; NVD `Awaiting Analysis`, CVSS v4.0
  `9.2 CRITICAL` CNA). Corregido en `8.2.36`, `8.3.37`, `8.4.28`, `8.5.13` y `8.6.0`. Sigue
  ausente de CISA KEV al `2026-11-22`. En ramas anteriores (`8.4.27 / 8.5.12`), sigue vigente la
  mitigación del 23 oct: `session.upload_progress.enabled=0`.
- **`ext/session: prevent creation of fixed sid in php_session_rfc1867` (PR #22113 de php-src)
  fue cerrado sin merge el `2026-11-14`**, así que la guarda de SID fijo que la sección 3
  registra como ausente sigue ausente; `session.use_strict_mode=1` sigue siendo el control
  necesario.
- **8.4.27 / 8.5.12 trajeron una regresión**: GH-24488, doble liberación en el GC de
  `SimpleXMLElement` que termina en `zend_mm_heap corrupted`. Corregida en php-src para `8.4.28`,
  publicada el `2026-11-19`. Si un host aún en `8.4.27` corrompe el heap con uso intensivo de
  SimpleXML, no es este clúster.
- **Avisos de distribuciones (verificado el `2026-11-22`)**: Debian Security Tracker registra
  `DSA-6574-1` (`CVE-2026-109618/109619`) y `DSA-6641-1` (`CVE-2026-115560`) para `php8.2` y
  `php8.4`. Ubuntu publicó `USN-8948-1` y `USN-8948-2` (`2026-10-21`) para `CVE-2026-109618/109619`;
  los paquetes para `CVE-2026-115560` siguen en `needs-triage` sin USN publicado. Red Hat rastrea
  el grupo bajo `RHSB-2026-013` y clasifica `CVE-2026-115560` como `Critical` (`2026-11-19`).

Definiciones de estado:

- **fail**: la vulnerabilidad o vector tuvo éxito bajo las condiciones medidas.
- **pass**: la contramedida bloqueó el caso probado, o la versión parchada no reprodujo el fallo.
- **n/a**: el prerrequisito no aplica (ej. vectores locales en auditorías remotas).
- **not tested**: sin medición empírica independiente en ese escenario.

## 1. CVEs de OOM y Corrupción de Estado

| Prueba / Vector | 8.4.21 | 8.4.26 | 8.4.27 | 8.5.12 | Notas |
|---|---|---|---|---|---|
| Aborto OOM / Corrupción de heap | Afectado por versión; no explotado | fail | pass | pass (0/3) | Control 8.4.27: 0/5 sin abortos; ramas corregidas bloqueadas en etapa 1 |
| RCE, `display_errors=On`, ASLR On | No probado | fail (3/3) | pass (0/5) | pass (0/3) | mod_php prefork; re-ejecución de control 3/3 en el mismo arnés |
| RCE, `display_errors=Off`, ASLR Off | No probado | fail (3/3) | pass | No probado aquí | Build con offsets calibrados; ramas fijas no probadas en este perfil |
| RCE, `display_errors=Off`, ASLR On | No probado | **alcanzado 10/10** con la cadena `pure/` del upstream en stock 128M/150 workers (10 bases `libphp` distintas, ejecución real de comando), 0/5 en 8.4.27; nuestra cadena de cookie 0/3 y la cadena 9bie anterior 0/3 | pass | No probado | Reclamación 12/12 retractada; la cookie de 4000 B depende del estado y la lectura de 0xC8000 necesita salida de errores para la etapa 1 |
| FPM decode OOM / `BG(unserialize)` colgante | No probado | Crash UAF determinista (502) comprobado en watchpoint; con struct reclamado por multipart, escritura controlada de 16 B en `sapi_module.ub_write = &system` -> RCE en lab | No probado | No probado | CVE-2026-109619; mecanismo por defecto = enlace de free-list sobre `used_slots`; variante controlada = fake `var_dtor_entries` (ASLR off, sesión de 24 B); 8.4.27 estable |
| Divulgación de memoria vía cookie | No probado | Parcial (cookie de 4000 B revela punteros de heap; HashTable inalcanzable; libphp acotado a ~1.88 MB con esa lectura, fijado con `zend_string` de 0xC8000 -- cadena 9bie, 8/8 con ASLR On) | pass | pass (0/3) | Dependiente de geometría; ramas fijadas: fuga no reproducible |
| CVE-2026-115560 (`GHSA-658j-r8rw-q6mx`) | No probado | No probado | No corregido (parchado en 8.4.28) | No probado (parchado en 8.5.13) | Publicado 2026-11-19 (CVSS 4.0 `9.2 CRITICAL`); corregido en `8.2.36 / 8.3.37 / 8.4.28 / 8.5.13 / 8.6.0` (no re-probado en lab); mitigación previa `session.upload_progress.enabled=0` |

Ramas fijadas 8.3.36 y 8.2.35 (mismo arnés, 3 corridas c/u): 0/3, bloqueadas en etapa 1 (fuga de heap). Registro crudo: `raw/fixed-branches-verify.txt`.

## 2. Cadenas a Nivel de Petición

| Cadena | 8.4.26 | 8.4.27 | 8.5.12 | ¿Remota? | Notas |
|---|---|---|---|---|---|
| A: upload-progress filename + LFI | fail | fail | fail | Requiere LFI | Evaluado con `strict=0`, `cleanup=Off`, `use_only_cookies=1` |
| A con `strict=1` | pass | pass | pass | Requiere LFI | Archivo bajo el SID elegido ausente |
| A con `cleanup=On` + race | No probado | No concluyente (2 intentos) | No probado | Requiere LFI | No representa garantía formal |
| B: local `/proc/self/mem` | n/a | n/a | n/a | No | Primitiva puramente local |
| C: desajuste de handler por directorio + gadget | fail | fail | fail | Nivel aplicativo | Probado en un proceso hijo prefork en mod_php |
| D: mod_php EG stale + spray de `zend_object` forjado | No probado | No probado | No probado | Remota según análisis de `ikow` | Scripts privados/paywall; vector independiente del leak de cookie y E-OOM; no cubierto por el cierre de ruta |
| D y E-OOM: cadenas de estado/OOM | Verificación pública; E-OOM alcanzó ejecución de comandos en lab con prerrequisitos | Verificación pública | No probado | D remota, E-OOM local en arnés | D/E completos no son públicos; variante controlada en `EVIDENCE.md` sección 10 |
| `PS(serializer)` entre peticiones | pass (sin residuo; mismatch + aborto OOM: prox req usa su propio INI) | pass (sin residuo; misma prueba) | No probado | n/a | FPM y mod_php |

## 3. Estado de Parches y Salvaguardas

| Elemento | Estado | Evidencia |
|---|---|---|
| 8.4.27 incluye arreglo para OOM/corrupción | pass | `NEWS`, diff de código fuente, control 0/5 |
| 8.4.27 reinicia `PS(serializer)` | fail (no presente; sin residuo explotable: handler e INI se mantienen emparejados) | Diff de código fuente + prueba de aborto por directorio |
| 8.4.27 incluye PR #22113 (guardia de SID fijo) | fail (no presente) | PR cerrado sin merge (2026-11-14); diff de código fuente |
| `session.use_strict_mode=1` bloquea SID fijo en A | pass | Laboratorio en 8.4.26 / 8.4.27 / 8.5.12 |
| `session.use_only_cookies=1` por sí solo bloquea A | fail | A tuvo éxito con SID enviado exclusivamente en multipart |
| `session.upload_progress.enabled=0` bloquea A | No probado (bloqueo esperado) | La Cadena A exige este manejador |
| `cleanup=On` bloquea A de forma determinista | No demostrado | 2 intentos de condición de carrera fallaron; no concluyente |
| Fuga de `PS(serializer)` entre peticiones | pass (no observada) | Pruebas h1/h2 en FPM y mod_php |
| Rama 8.5 `fatal_error_backtraces` | pass (no reproducida) | Build con símbolos; zval UNDEF -> IS_ARRAY_EX válido; 0 anomalías en barridos |
| Corrupción de memoria compartida en OPcache | pass (no reproducida) | Diferencial 8.4.26 vs 8.4.27; wasted_memory=0; 8.4.27 almacena entrada válida |

## 4. Fiabilidad de PoCs Públicas

| PoC / Herramienta | Reclamación | Estado Independiente |
|---|---|---|
| 9bie | Bypass de ASLR / RCE | pass en laboratorio con `display_errors=On` (8/8 ASLR On, 8 bases distintas; 5/5 Off, 1 base); la cadena anterior 0/3 con `display_errors=Off` + ASLR On; la cadena `pure/` del upstream **10/10** con `Off` + ASLR On en el perfil stock 128M/150 workers (`raw/9bie-pure-off-aslr-on-10run.txt`); `raw/9bie-aslr-on-8run.txt`, `raw/9bie-aslr-off-5run.txt`, `raw/9bie-display-off-3run.txt`; el autor reporta 10/10 con el perfil stock de 150 workers; dependiente de la memoria del host |
| ikow A/B/C | Cadenas | Código analizable; A/C requieren prerrequisitos; B es local |
| ikow D/E | Scripts de verificación | Públicos; exploits completos cerrados/de pago |
| GoldraK scanner A/C/E | 24/24 vulnerable | pass para A/C/E; no mide OOM; 8.4.27 omitido de la tabla |
| dinosn | RCE asistido en lab | pass como asistido en lab; no es una PoC remota universal |
| php2shellbt | Escáner | fail: falso positivo contra 8.4.27; CVEs mal etiquetados |
| eness | Placeholder | n/a |

## 5. Alcance de Despliegue

| Capa | Qué se probó | Generalización |
|---|---|---|
| Oficial `php:8.4.26-apache` | RCE 3/3 On/ASLR On; 3/3 Off/ASLR Off; cadena de cookie 0/3 Off/ASLR On, cadena `pure/` de 9bie 10/10 con `Off` + ASLR On en stock 128M (0/3 en 8M) | Primitiva a nivel de motor PHP; dependiente del build/allocator |
| Oficial `php:8.4.27-apache` | 0/5 control | Parche oficial para la clase OOM |
| Nextcloud 33.0.x test, PHP 8.4.21 `mod_php` | Versión/configuración validada; RCE no ejecutado | Primitiva independiente de la app; dependiente del despliegue |
| FPM A/C/E | RCE con prerrequisitos de laboratorio | Dependiente de aplicación/configuración |
| Otras aplicaciones PHP | No probado | Esperable bajo condiciones idénticas; no demostrado |

## 6. Brechas y Conclusiones Abiertas

- La secuencia FPM con `BG(unserialize)` colgante se reprodujo hasta el crash determinista por UAF (DoS). Con el struct reclamado por el multipart, la estructura forjada permite una escritura de 16 B y alcanzó RCE en laboratorio con ASLR desactivado (`setarch x86_64 -R`), verificado tanto en compilaciones de prueba como en la imagen oficial `php:8.4.26-fpm`.
- La variante remota bajo ASLR activo en FastCGI quedó descartada debido al aislamiento de flujos stdout y la dispersión de memoria de Zend MM. En `mod_php` el panorama es distinto: la cadena 9bie fija `libphp` con una lectura OOB de 0xC8000 y alcanza RCE con ASLR activo (8/8 replicado); nuestra cadena de cookie sola se queda en divulgación de heap con lectura de 4000 B.
