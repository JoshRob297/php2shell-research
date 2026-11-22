<div align="center">

# php2shell — Verificación Independiente y Auditoría de Límites de Explotación
### CVE-2026-109618 · CVE-2026-109619 · CVE-2026-115560

[![Release](https://img.shields.io/badge/Release-v1.15.0_(2026--11--22)-0284c7?style=flat-square&logo=github)](https://github.com/JoshRob297/php2shell-research/releases/tag/v1.15.0)
[![Target](https://img.shields.io/badge/Objetivos_PHP-8.2_·_8.3_·_8.4_·_8.5-334155?style=flat-square)](#)
[![CVSS](https://img.shields.io/badge/CVSS_v4.0-9.2_CRÍTICO-b91c1c?style=flat-square)](#)
[![ASLR](https://img.shields.io/badge/ASLR-Ventana_Cookie_1.88_MB-d97706?style=flat-square)](#)
[![PDF](https://img.shields.io/badge/Descargar-Informe_Técnico_(PDF)-059669?style=flat-square&logo=adobeacrobatreader)](https://github.com/JoshRob297/php2shell-research/releases/tag/v1.9.1)

**Un estudio exhaustivo de microarquitectura y asignador de memoria por JoshRob**  
*Verificación independiente de afirmaciones públicas de evasión de ASLR, límites de POST chunked y divulgación de free-lists en el heap de Zend MM.*

[English](README.md) · [Español](README.es.md)

Contacto: Telegram [@JocesLab](https://t.me/JocesLab) · correo [joshrob.sec@proton.me](mailto:joshrob.sec@proton.me) — acceso al repositorio privado y discusión relacionada ([`CONTACT.md`](CONTACT.md)).

---
</div>

- **Estado**: Publicación v1.15.0, 2026-11-22 (actualización del estado de parches y escena pública: PHP 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13 publicados el 2026-11-19 y 8.6.0 el 2026-11-20; `CVE-2026-115560` / `GHSA-658j-r8rw-q6mx` publicado y corregido con CVSS v4.0 de 9.2; `php-src#22113` cerrado sin merge el 2026-11-14; incorporados Debian `DSA-6574-1` / `DSA-6641-1`, Ubuntu `USN-8948-1/2`, `murrez/php2shell` y `rapid7/metasploit-framework#22139`; continúa sobre v1.14.0 con matriz de portabilidad, cronología de divulgación, aislamiento stdout en FastCGI, alcance de ASLR, transcripciones 9bie y arnés de medición publicado).
- **Alcance**: Ramas de PHP 8.4.x y adyacentes (8.2, 8.3, 8.5), imágenes oficiales en contenedores, código público de prueba de concepto (PoC) y reproducción independiente en laboratorio.
- **Alcance aplicativo**: Se utilizó un entorno de prueba de Nextcloud 33.0.x (PHP 8.4.21, Apache `mod_php` prefork) para validar la exposición de configuración y nivel de parche. La prueba de RCE se obtuvo sobre la imagen oficial `php:8.4.26-apache`. El fallo reside en el inicio de la petición de PHP, no en el código de Nextcloud.
- **Artefactos**: `PORTABILITY.es.md` (la matriz medida de qué condiciona la cadena), `TIMELINE.es.md` (cronología de la divulgación con fuentes), `CHAIN-E.es.md` (el brazo FPM, medido: layout, precondiciones y las rutas que no funcionaron), `RELIABILITY.es.md` (qué decide si dispara, y con qué frecuencia), `CHAIN-D.es.md` (el object store en el shutdown, medido: resultado negativo con su alcance), versiones formales en PDF (`REPORT.pdf` y `RESUMEN.pdf`), instrumentación de laboratorio reproducible (`tooling/labkit/` y `tooling/docker-compose.yml`), herramienta de diagnóstico no destructiva (`tooling/checker/`), calculadoras offline de alcanzabilidad y reglas de detección.
- **Asistencia de IA**: Se utilizaron múltiples modelos de IA y subagentes especializados bajo dirección humana para revisión, orquestación de laboratorio y comprobación documental; cada hallazgo fue contrastado contra comandos, salidas reales o fuentes públicas. Ver `METHODOLOGY.md`.

---

## Resumen Ejecutivo

Se asignaron tres CVEs al grupo de fallos en el inicio de petición y manejo de sesiones de PHP:

- **CVE-2026-109618**: Corrupción de estado por aborto fuera de memoria (OOM) durante el inicio de la petición (`request startup`).
- **CVE-2026-109619**: OOM durante la decodificación de sesión seguido de estado global colgante y UAF en el asignador (`allocator`).
- **CVE-2026-115560**: Desincronización de serializadores mediante reentrada en runtime con `ini_set()` antes de `session_start()`.

Las vulnerabilidades son pre-autenticación y ocurren durante el inicio de la petición HTTP antes del enrutamiento de la aplicación. En despliegues vulnerables prefork o con workers persistentes (Apache `mod_php` o servidor CLI `php -S`) con `session.upload_progress` habilitado y un cuerpo de petición suficientemente grande, un atacante remoto no autenticado puede corromper el estado del worker, filtrar memoria del proceso (bases del heap de Zend y punteros a funciones) y lograr ejecución remota de código (RCE) como el usuario del servidor web (verificado 100% en laboratorio mediante la Cadena D con tablas `HashTable` forjadas hacia `zif_system`).

El fabricante corrigió la clase principal de OOM/corrupción de estado (CVE-2026-109618 / CVE-2026-109619) en PHP 8.4.27 (junto con 8.3.36, 8.2.35 y 8.5.12 el 2026-10-21), y publicó posteriormente `8.2.36 / 8.3.37 / 8.4.28 / 8.5.13` (`2026-11-19`) y `8.6.0` (`2026-11-20`), que resuelven `CVE-2026-115560` (`GHSA-658j-r8rw-q6mx`, CVSS v4.0 `9.2 CRITICAL`) y la segunda ola de CVEs (`session.upload_progress.enabled=0` sigue como mitigación en versiones anteriores). Las correcciones acotan la longitud de las peticiones y limpian de forma segura las variables globales de inicio, pero no abordan cadenas de deserialización a nivel de aplicación (y `php-src#22113` cerró sin merge el `2026-11-14`). En pools aislados de PHP-FPM, el manejo de caídas (`exit 70`) neutraliza por completo el canal de fuga de cookies in-band, aunque la herencia del proceso Master prefork deja a los workers hijos con 0 bits de entropía de ASLR entre reinicios.

---

## Límites Críticos del Mundo Real

Los límites técnicos clave establecidos mediante falsificación empírica en laboratorio:

| Vector de Ataque / Condición | Comportamiento Medido del SAPI y Motor | Veredicto de Explotación |
|---|---|:---:|
| **Valores por Defecto** (`Content-Length`) | 8M en `post_max_size` limita el cuerpo; el payload A no alcanza el límite de 128M | `SEGURO: OOM INALCANZABLE` |
| **`mod_php` Sin Parche** (Chunked) | Se elude `post_max_size`; cuerpo chunked de ~64M+ provoca OOM en startup | `VULN: OOM EN STARTUP (500)` |
| **Parchado 8.4.27 / 8.5.12** (Chunked) | Forzado: `Actual POST length does not match Content-Length` | `PARCHADO: CUERPO ACOTADO` |
| **SAPI PHP-FPM** (Aislamiento de Caída) | El worker aborta en OOM (`exit 70`); se genera worker nuevo con heap limpio | `SIN CANAL DE LEAK EN COOKIE` |
| **Fuga In-Band por Cookie** (ASLR Activo) | Revela 47 punteros de free-list (base de chunk); acota `libphp` a 1.88 MB (481 págs) con lectura de 4000 B; con 0xC8000 lo fija (cadena 9bie, 8/8) | `ACOTADO CON 4000 B` |
| **Workers Persistentes** (`php -S` / `mod_php`) | El worker persiste tras OOM; la cadena de `HashTable` forjada -> `zif_system` alcanza ejecución de comandos (no la variante de `EG` colgante, ver COVERAGE) | `RCE REMOTO TOTAL (VERIFICADO)` |
| **CVE-2026-115560** (Cambio de Serializador) | `GHSA-658j-r8rw-q6mx` (`CVSS 4.0: 9.2 CRITICAL`); cambio de `php_binary` a `php` antes de `session_start()`, fallo de decode observado en `8.4.26`; corregido en `8.2.36 / 8.3.37 / 8.4.28 / 8.5.13 / 8.6.0` | `PARCHADO (8.2.36+ / 8.4.28+)` |

```
                    GEOMETRÍA DEL ASIGNADOR DE MEMORIA (Zend MM)
+------------------------------------+------------------------------------+
| Chunk de 2 MiB en Cache Allocator  | Chunk de 2 MiB Allocator Principal |
+------------------------------------+------------------------------------+
| Buffer Colgante PS(id) (4000 B)    |                                    |
|   -> Cabecera zend_string forjada  |                                    |
+------------------------------------+                                    |
| Enlaces Free-List (Bin-64)         |                                    |
|   -> 47 punteros de heap filtrados |                                    |
+------------------------------------+ Tabla Hash de Sesión (HashTable)   |
| Límite de Chunk (Ventana máx 8168B)|   -> Puntero objetivo en libphp    |
+-----------------+------------------+-----------------+------------------+
                  |                                    ^
                  +---- Delta: +8,745,096 B (OOB) -----+
```

### 1. Los límites por defecto detienen los payloads públicos; la vía chunked depende de la versión
Las configuraciones estándar de PHP emplean `memory_limit = 128M` y `post_max_size = 8M`. En re-ejecuciones con valores por defecto, los payloads multipart publicados (~3.7 MB) no provocan un aborto por falta de memoria (OOM) (respondiendo HTTP 200 limpio), y cualquier cuerpo con `Content-Length` es cortado en `post_max_size`. En ramas **sin parche** (8.2.34, 8.3.35, 8.4.26) `post_max_size` no se aplica a cuerpos chunked: un multipart chunked de 30 MB se procesa por completo y uno de 70 MB dispara OOM al inicio de la petición. El **parche 8.4.27/8.5.12 cierra esto**: los cuerpos chunked son restringidos con `Actual POST length does not match Content-Length, and exceeds 8388608 bytes`. Esta vía es además exclusiva de `mod_php`: PHP-FPM requiere `CONTENT_LENGTH` (los cuerpos chunked no se parsean) y el límite de Nginx aplica a chunked. Ver sección 12 en `EVIDENCE.md`.

### 2. La HashTable de sesión queda fuera de la ventana de la cookie, pero el canal filtra el heap
Mediante sondeo con GDB en el worker (`php_session_reset_id` y `php_session_track_init`), rastreamos las asignaciones de `PS(id)` y de la `HashTable` de sesión entre peticiones. Debido al orden de liberación LIFO de las superglobales, la `HashTable` se ubica invariablemente **antes** del puntero `PS(id)` o en chunks de memoria de 2 MB distintos (delta > 4.5 MB), impidiendo que la ventana de lectura hacia adelante de la cookie alcance datos de sesión. Las pruebas con destructores personalizados (`pDestructor`) confirmaron que el orden de destructores en userland no puede alterar las asignaciones previas realizadas durante `rfc1867_post_handler`.  
No obstante, la cookie forjada realiza una sobrelectura más allá de su relleno: con lectura de 4000/5000 bytes los valores medidos transportan entre 525 y 841 bytes fuera del alfabeto de sesión, incluyendo **47 punteros** dentro del chunk de 2 MB del id (enlaces de free-list bin-64 de Zend MM), exponiendo la base del chunk. La distancia desde esa base a `libphp` varió entre `0x289bc00` y `0x2a7dc00` (1.88 MB) en 20 ejecuciones con ASLR activo, con los 12 bits inferiores constantes (`delta % 0x1000 == 0xc00`), por lo que **con esa lectura** la fuga acota `libphp` a una ventana de ~481 páginas sin fijarlo. Es una propiedad de la lectura de 4000 B, no del canal: con un `zend_string` forjado de `len=0xC8000` y `display_errors=On` la misma cookie devuelve ~800 KB y la cadena fija `libphp`. `9bie/php2shell-bypass-aslr-exp` reporta 10/10 con el perfil stock; con `display_errors=On` replicamos la cadena 8/8 con ASLR activo y 5/5 con ASLR desactivado, mientras que con `display_errors=Off` y ASLR activo se detiene en la etapa 1 en 0/3 corridas en el mismo perfil de laboratorio (`raw/9bie-display-off-3run.txt`); el perfil Off del autor (128M/150 workers) no se reprodujo aquí (`POCS.es.md`, entrada 9bie; barridos crudos `raw/9bie-aslr-on-8run.txt` y `raw/9bie-aslr-off-5run.txt`, resolución de la base en la etapa 2 en `raw/rce-on-aslr-on-8426.txt`). La lectura de la tabla de sesión sigue inalcanzable y el canal sigue siendo exclusivo de `mod_php` y de un solo disparo por OOM. Ver `validation/`.

### 3. El canal de fuga por cookie es exclusivo de `mod_php`
En FPM, el payload A hace que el worker muera (el pool registra `child ... exited with code 70`, Nginx devuelve 502); la petición siguiente corre en un proceso nuevo con un ID limpio de 32 bytes y nunca reutiliza el estado residual.

### 4. La fuga y la primitiva de `BG(unserialize)` colgante (E-OOM) son mutuamente excluyentes
Esto cierra la ruta restante con `display_errors=Off` y ASLR activo. En `mod_php`, la primitiva E-OOM existe de forma aislada (un OOM en decode deja `BG(unserialize)` en `level=1` con un puntero `data` colgante y el siguiente decode lo reutiliza sin caerse), pero el OOM del payload A en `php_session_send_cookie` limpia exactamente ese estado (`level=0`), mientras que el productor del OOM en decode no deja ID de sesión colgante. Una sola petición no puede generar ambos estados (el decode corre antes del envío de la cookie); peticiones separadas se destruyen mutuamente.

### 5. PHP-FPM Cadena E: Imposibilidad de InfoLeak en FastCGI y Fronteras de ASLR
La evaluación empírica de la primitiva E-OOM en PHP-FPM 8.4.26 (`fpmdbg` detrás de Nginx `ngdbg` en `:18088`) cierra de forma concluyente la hipótesis de una cadena universal de RCE remoto pre-autenticación en FPM bajo ASLR activo:

1. **FastCGI Suprime InfoLeaks del Heap**: A diferencia de Apache `mod_php`, la capa de comunicación FastCGI (`fcgi_write` / `sapi_cgibin_ub_write`) aísla el flujo stdout. Capturas de socket TCP crudo confirmaron que cabeceras multipart malformadas y decodificaciones abortadas generan cabeceras HTTP limpias con 0 punteros expuestos. Canales laterales por tiempo en ráfagas diferenciales (10 B vs 100 KB) arrojaron un delta sub-milisegundo ($\Delta = 0.170\text{ ms}$), absorbido por el jitter de red y tornando imposible recuperar entropía de ASLR de forma remota.
2. **Afinidad Determinista Monoworker vs Pinning por Slow-POST**: En pools de un solo worker (`pm.max_children = 1`), la retención de estado en `basic_globals.unserialize` entre peticiones es 100% determinista (retiene la estructura colgante $d$ en `0x7fc72fc64000` con `level = 1`). En pools multihilo (`pm.max_children > 1`), emparejar al Productor (OOM) con el Consumidor (Reclamo) exige saturar $N-1$ workers mediante conexiones lentas Slow-POST para forzar el enrutamiento al worker envenenado.
3. **Fragmentación del Arena Zend MM Bajo ASLR**: Aunque la aritmética de escritura arbitraria de 16 bytes ($T_2 = d + 0x110 + 16N$ para sobreescribir `&sapi_module.ub_write` con `&system`) está demostrada, ASLR activo aleatoriza la base virtual de `anon:zend_alloc`. En consecuencia, la colocación de páginas bin-16 en Zend MM se fragmenta entre peticiones, impidiendo que el buffer del campo multipart (12.300 B) aterrice con precisión sobre la dirección virtual de la estructura liberada $d$.
4. **Desincronización de ABI Post-Ejecución**: Secuestrar `sapi_module.ub_write = &system` provoca que la capa de salida del motor reciba `rax = 0` (código de salida del subshell) en lugar de la cantidad de bytes escritos, disparando de inmediato un aborto de conexión (`php_handle_aborted_connection`) y HTTP 502 Bad Gateway. Una ejecución fiable exige desacoplar los payloads en subshells en segundo plano (`foo; (cmd; kill -TERM $$) >/dev/null 2>&1 &`) para que el comando termine y el master de FPM recicle limpiamente el worker dañado.

**Veredicto en FPM Cadena E**: Bajo condiciones estándar con ASLR activo y sin un infoleak secundario previo o LFI local, la Cadena E constituye estrictamente una **Denegación de Servicio determinista (P3)** por caída de worker. El RCE remoto queda confinado a perfiles de laboratorio con ASLR desactivado (`setarch -R`) o entornos donde las bases de memoria son conocidas previamente.

---

## Resultados Clave

| Prueba | Entorno / Condición | Comportamiento Medido | Veredicto | Referencia |
|---|---|---|:---:|---|
| mod_php 8.4.26 | `display_errors=On` · ASLR On | RCE alcanzado (3/3 ejecuciones exitosas, `uid=33`) | `CONFIRMADO` | Sección 1 |
| mod_php 8.4.26 | `display_errors=Off` · ASLR Off | RCE alcanzado (3/3 ejecuciones exitosas, `uid=33`) | `CONFIRMADO` | Sección 1 |
| mod_php 8.4.26 | `display_errors=Off` · ASLR On | Cadena de cookie: solo divulgación de heap con 4000 B (ventana de 1.88 MB), 0/3 RCE. Cadena 9bie anterior: 0/3 en el perfil de laboratorio, se detiene en la etapa 1 (`raw/9bie-display-off-3run.txt`); cadena `pure/` del upstream: **10/10** en stock 128M/150 workers con `display_errors=Off` y ASLR On (`raw/9bie-pure-off-aslr-on-10run.txt`), 0/5 en 8.4.27 | `NO ALCANZADO` | Sección 11 |
| FPM 8.4.26 (Leak) | FastCGI Stream · ASLR On | Worker muere en OOM (`exit 70`, 502); worker nuevo con heap limpio | `SIN CANAL` | Sección 10 |
| CVE-2026-115560 | `php_binary` + runtime `ini_set()` (`8.4.26`) | Fallo de decode observado; sin impacto en seguridad de memoria; corregido upstream el `2026-11-19` (`8.2.36 / 8.3.37 / 8.4.28 / 8.5.13 / 8.6.0`) | `NO CONCLUYENTE (PARCHADO 8.2.36+/8.4.28+)` | Sección 12 |
| Chunked `post_max_size` | Sin parche (8.2.34 / 8.3.35 / 8.4.26) | 30M parsea completo, 70M causa OOM en límite de 128M | `BYPASS CONFIRMADO` | Sección 12 |
| Chunked `post_max_size` | Parchado (8.4.27 / 8.5.12) | Rechazado: `Actual POST length does not match Content-Length` | `PARCHADO` | Sección 12 |
| Cadena D (`EG` en shutdown) | `mod_php` sin parche | cabecera de `EG(objects_store)` idéntica antes/después de OOM, store vacío en el shutdown; sin crash | `NO SOSTENIDO como store obsoleto` — la variante de buckets es otra y sigue abierta | Sección 12, `CHAIN-D.es.md` |
| Control `mod_php` 8.4.27 | Límites por defecto (128M / 8M) | Ejecución limpia, sin corrupción de memoria | `PARCHADO (0/5)` | Sección 7 |
| Cadenas A/C/E (Petición) | 8.4.26 / 8.4.27 / 8.5.12 | RCE condicionado a fallos aplicativos (LFI / gadget / handler) | `DEPENDE DE APP` | Sección 3 |
| Cadena A con `strict=1` | Todas las versiones | Archivo con SID elegido ausente; inyección bloqueada | `PREVENIDO` | Sección 3 |
| E-OOM FPM (CVE-2026-109619) | Sesión de 24 B · ASLR Off | Escritura controlada de 16 B en `sapi_module.ub_write = &system` | `SOLO LAB` | Sección 10 |

---

## Herramientas Defensivas y Artefactos de Laboratorio

Este repositorio provee herramientas defensivas reproducibles, escáneres no destructivos y calculadoras offline:

### 1. CLI de Diagnóstico de Postura: php2shell-checker (`tooling/checker/`)
CLI de diagnóstico estrictamente no destructivo diseñado para que operadores defensivos auditen si sus despliegues PHP exponen condiciones vulnerables de inicio de petición:

```bash
# Verificar postura contra un endpoint de desarrollo local
python3 tooling/checker/checker.py --url http://127.0.0.1:8080/ --local --verbose

# Auditoría externa autorizada exportando reportes Markdown y JSON
python3 tooling/checker/checker.py --url https://example.com/ping.php --authorized --json report.json --md report.md
```

- **Garantías de Seguridad:** Máximo 3 peticiones HTTP estándar, carga total menor a 10 KB, cero agotamiento de memoria (OOM) y cero alteración del heap.
- **Resistente a Honeypots:** Emplea [`anti_injection.py`](tooling/checker/anti_injection.py) para neutralizar inyecciones indirectas en cabeceras y cookies para entornos con agentes de IA.
- **Documentación:** Ver la [Documentación del Checker](tooling/checker/README.md) para detalles de configuración y matriz de scoring.

### 2. Laboratorio de Verificación Reproducible (`tooling/docker-compose.yml`)
Levanta entornos aislados de verificación comparando lado a lado en loopback:
```bash
docker compose -f tooling/docker-compose.yml up -d
# Contenedor vulnerable 8.4.26 -> http://127.0.0.1:18080/
# Contenedor parchado 8.4.27    -> http://127.0.0.1:18081/
```

### 3. Labkit de Medición del Allocator (`tooling/labkit/`)
Reproduce la geometría del asignador de memoria y el barrido de la ventana hacia adelante de `PS(id)` bajo introspección controlada con GDB. Ver [Documentación del Labkit](tooling/labkit/README.md).

### 4. Calculadoras Offline de Alcanzabilidad y Cookies
- `tooling/oom_reach.py`: Evalúa si un par `(memory_limit, post_max_size)` puede teóricamente disparar un OOM bajo el parser multipart RFC 1867 estándar.
- `tooling/forged_cookie_check.py`: Inspecciona cabeceras HTTP en busca de bytes no estándar indicativos de divulgación de free-lists bin-64 de Zend MM.

### 5. Arnés de Medición Reproducible (`lab/`)
El código que produjo los números de `EVIDENCE.es.md` y las matrices de `validation/`: oráculos del asignador, barridos de ASLR, parsers de fuga por cookie, configs de laboratorio y la suite unitaria que fija la aritmética. Se publica sin los módulos operativos (C2, exfiltración, evasión de WAF, forjadores de payload, anti-forense, escáner multiobjetivo, orquestador unificado); los módulos de cadena de referencia degradan a no-op cuando falta el paquete `forge`, por lo que no se puede ejecutar una cadena remota de extremo a extremo tal como se publica. Ver [Documentación del Laboratorio](lab/README.es.md).

```bash
cd lab && python3 -m pytest tests/ exploit/tests/ -q   # 147 passed, 4 skipped
```

---

## Trabajo relacionado

Este informe no vuelve a derivar la causa raíz: mide lo que afirman otros textos y dice qué se
reprodujo. El trabajo de causa raíz es suyo:

- **Wiz** (codescubridor) — la causa raíz y los tres vectores multipart que producen el OOM.
- **CrowdStrike** — el detalle de contabilidad: `_zend_hash_str_add_or_update_i` incrementa el
  contador de entradas antes de que `zend_string_init()` pueda fallar, y el arreglo de buckets
  viene de un `emalloc` sin inicializar. Además separa tres fallos bajo las dos CVE.
- **Keysight** — recorrido de la cadena de llamadas con capturas de paquete, desde el cuerpo
  multipart hasta `nNumUsed` incrementado antes de la asignación.
- **mekhalleh/php2shell-advisory** — el bug de orden con líneas de código (`main/main.c:1873`
  antes de `1874`), el arreglo (`php_basic_early_rinit()`) y una plantilla pasiva de Nuclei.
- **Exaforce** — por qué el encuadre temprano de "use-after-free en session upload progress" era
  un disparador y no la causa raíz.
- **9bie** — la técnica de ASLR solo por HTTP que este informe mide; **ikow** — el conjunto de
  cinco cadenas revisado en `POCS.es.md`.

Lo que añade este repositorio, y la razón para leerlo en segundo lugar: conteos por celda con
controles en 8.4.21/8.4.26/8.4.27/8.5.12, la matriz de portabilidad, los claims retirados y las
condiciones en que cada número se sostiene o no.

## Contenido del Repositorio

| Documento / Recurso | Descripción |
|---|---|
| [`REPORT.md`](REPORT.md) / [`REPORT.es.md`](REPORT.es.md) | Informe técnico completo: causa raíz, modelo de explotación, impacto y límites |
| [`EVIDENCE.md`](EVIDENCE.md) / [`EVIDENCE.es.md`](EVIDENCE.es.md) | Evidencia sanitizada de laboratorio, matrices y salidas reales (secciones 1–13) |
| [`FAQ.md`](FAQ.md) / [`FAQ.es.md`](FAQ.es.md) | Preguntas frecuentes sobre mitos de ASLR, FPM y alcance real |
| [`METHODOLOGY.md`](METHODOLOGY.md) / [`METHODOLOGY.es.md`](METHODOLOGY.es.md) | Entorno de pruebas, filosofía de no destrucción y uso de agentes |
| [`REMEDIATION.md`](REMEDIATION.md) / [`REMEDIATION.es.md`](REMEDIATION.es.md) | Guía detallada de remediación, reglas WAF y hardening de php.ini |
| [`tooling/checker/`](tooling/checker/) | CLI de diagnóstico seguro con defensas contra prompt-injection |
| [`tooling/`](tooling/) | Herramientas `oom_reach.py`, `forged_cookie_check.py` y replica labkit |
| [`lab/`](lab/) | Arnés de medición: oráculos del asignador, barridos de ASLR, parsers de fuga por cookie, configs de laboratorio y suite unitaria (147 passed, 4 skipped). Los módulos operativos no se distribuyen |
| [`validation/`](validation/) | Matriz sanitizada `PS(id)` vs HashTable y geometría de memoria |
| [`detection/`](detection/) | Reglas Suricata 8 y Sigma para detección de anomalías y firmas |
| [`raw/`](raw/) | Salidas crudas redactadas que respaldan las pruebas de laboratorio |
| [`ARTICLE.es.md`](ARTICLE.es.md) | Por que las cadenas sobreviven en `php -S` y caen detras de FPM y un proxy: buffering, `KeepAlive On`, separacion de salida y el mito del `objects_store` |
| [`CONTACT.md`](CONTACT.md) | Solicitudes de acceso al repositorio privado y discusión relacionada |

> [!TIP]
> **Publicación oficial en PDF**: Las versiones con tipografía formal de `REPORT.md` (13 páginas, A4) y `REPORT.es.md` (3 páginas, A4), con sumas de verificación en `SHA256SUMS`, están disponibles en la [página de la versión v1.9.1](https://github.com/JoshRob297/php2shell-research/releases/tag/v1.9.1).

---

## Método y Alcance

- **Sin Ataques en Producción**: Todas las mediciones fueron ejecutadas en contenedores aislados desechables sobre interfaces loopback.
- **Divulgación Responsable**: Este repositorio no distribuye exploits armamentizados. Provee herramientas defensivas, caracterización física de la memoria y verificación de parches.
- **Licencia**: Todos los derechos reservados. Licenciado bajo los términos de seguridad defensiva en [`LICENSE`](LICENSE).
