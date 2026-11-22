# Cronología de la divulgación (UTC)

[English](TIMELINE.md) · [Español](TIMELINE.es.md)

Compilada de fuentes públicas, con nuestros eventos de laboratorio marcados como tales. El
objetivo es que el orden sea verificable: varias afirmaciones en circulación solo tienen sentido
contra esta línea de tiempo.

| Fecha/hora | Evento | Fuente |
|---|---|---|
| 2026-08-11 | Calif reporta el primer bug; OpenAI el mismo día por la misma causa raíz | PHP Foundation |
| 2026-08-24 | Wiz reporta sus hallazgos | Wiz |
| 2026-09-21 | PHP reconoce los reportes y empieza el fix coordinado | Wiz |
| 2026-10-20 15:00 | Filtración de los IDs de CVE con hora y CVSS 10.0 incorrectos | PHP Foundation |
| 2026-10-20 19:30 | PHP adelanta el pre-aviso y mueve el release del 22 al 21 | php.net archive |
| 2026-10-21 03:02 | Cloudflare publica reglas WAF preventivas | Cloudflare |
| 2026-10-21 07:41 | Chainguard publica imágenes con el fix, antes del release | PHP Foundation |
| 2026-10-21 07:43 | Cloudflare reporta los primeros ataques | Sansec / Cloudflare |
| 2026-10-21 11:35 | Hadrian reporta explotación "a escala" vía upload progress | Brandefense |
| 2026-10-21 14:00 | Release coordinado: 8.2.35, 8.3.36, 8.4.27, 8.5.12 | php.net |
| 2026-10-21 14:17 | NVD registra ambas CVE (`CVE-2026-109618`, `CVE-2026-109619`) | NVD |
| 2026-10-21 13:56 / 15:33 | Ubuntu publica `USN-8948-1` y `USN-8948-2` para `CVE-2026-109618/109619` (`php8.1/8.3/8.5` y ESM `5..7.4`) | Canonical / Ubuntu |
| 2026-10-21 19:36 | **Nuestro Nextcloud se remedia a 8.4.27** | este proyecto |
| 2026-10-21 20:30 | Huntress: sin explotación en su base de socios | Brandefense |
| 2026-10-21 21:03 | KEV de CISA sigue sin listar ninguna de las dos | CISA |
| 2026-10-22 | **Lab:** RCE 3/3 en `php:8.4.26-apache`, `display_errors=On`, ASLR encendido | este proyecto |
| 2026-10-22 | **Lab:** RCE 3/3 con `display_errors=Off` y ASLR apagado | este proyecto |
| 2026-10-22 | Amazon Threat Intelligence: primeros intentos el 17-oct, cuatro días antes del parche, desde redes de anonimización | BleepingComputer |
| 2026-10-22 | **Lab:** la cookie forjada filtra heap y acota `libphp` a una ventana de 1.88 MB; la HashTable de sesión queda fuera de alcance | este proyecto |
| 2026-10-22 | **Lab, FPM:** cadena E reproducida (UAF cross-request de `BG(unserialize)`, 502 determinista); 8.4.27 la cierra | este proyecto |
| 2026-10-22 | **Lab, FPM:** escritura de 16 B y RIP en `zend_error_cb = &system` confirmados; faltaba el argumento | este proyecto |
| 2026-10-22 | Se reserva `CVE-2026-115560` en MITRE/CVE | MITRE |
| 2026-10-23 | **Lab, FPM:** RCE completa — `sapi_module.ub_write = &system` ejecuta `id` como www-data, con ASLR apagado y sesión plantada de 24 B | este proyecto |
| 2026-10-23 | PHP publica advisory informativo de un tercer issue, **CVE-2026-115560**; sin fix en las versiones de emergencia, mitigación `session.upload_progress.enabled=0` | php.net / oss-sec |
| 2026-10-24 | **Lab:** el leak de cookie no existe en FPM (A mata al worker, exit 70); en `mod_php` el leak y la primitiva de `BG(unserialize)` colgante son mutuamente excluyentes — la ruta Off + ASLR on queda cerrada por ambas vías | este proyecto |
| 2026-10-24 | **Lab:** bypass de `post_max_size` con chunked confirmado (claim de chain D de ikow): chunked 30 MB parsea completo, chunked 70 MB hace OOM en request startup con 128M/8M | este proyecto |
| 2026-10-26 | **CISA agrega ambas CVE a KEV**, fecha límite federal 29 oct | CISA |
| 2026-10-27 | La prensa confirma explotación y el plazo de tres días para agencias | The Register |
| 2026-10-28 | KEV agrega CVE-2026-46300 (kernel Linux), documentada como encadenable con este par para llegar a root (fecha límite 31 oct) | CISA |
| 2026-11-09 | Corte histórico (`v1.14.0`): en esa fecha la última estable seguía siendo 8.4.27 / 8.5.12 (8.4.28 y 8.5.13 en RC1) y CVE-2026-115560 seguía sin fix estable | este proyecto (`v1.14.0`) |
| 2026-11-13 | Se abre el PR `rapid7/metasploit-framework#22139` (`Attempt at php2shell`); sigue abierto sin merge al `2026-11-22` | GitHub |
| 2026-11-14 23:23 | PR `#22113` de `php-src` (`fixed sid` en `php_session_rfc1867`) **cerrado sin merge** (`merged_at: null`) | php-src |
| 2026-11-18 | NCSC-NL actualiza su rastreo operativo (`NCSC-NL/php2shell`: 976 productos rastreados, 211 vulnerables, 218 corregidos; push `2026-11-19`) | NCSC-NL |
| 2026-11-19 | **Segunda ola PHP:** PHP Group anuncia `8.2.36`, `8.3.37`, `8.4.28`, `8.5.13` (tags/releases GitHub `2026-11-21`), corrigiendo `CVE-2026-115560` (`GHSA-658j-r8rw-q6mx`) y ~14 CVEs nuevos (`14:05Z..14:08Z`) | php.net / php-src |
| 2026-11-19 14:41–15:17 | Publicación oficial de `CVE-2026-115560` (`14:42Z` MITRE, `15:17Z` NVD; CNA CVSS v4.0 `9.2 CRITICAL`); Red Hat lo clasifica `Critical` (`14:41Z`); Ubuntu marca paquetes como `needs-triage` (`14:00Z`) | MITRE / NVD / Red Hat / Ubuntu |
| 2026-11-20 | Se publica PHP `8.6.0`; NVD modifica `CVE-2026-109618` / `CVE-2026-109619` (referenciando avisos Siemens `ssa-166980`, `ssa-566435`, `ssa-566512`) | php.net / NVD / Siemens |
| 2026-11-22 | **Corte (`v1.15.0`):** Debian Security Tracker registra `DSA-6574-1` (`109618/109619`) y `DSA-6641-1` (`115560`) para `php8.2/8.4` (fecha exacta en web Debian no verificada por desafío anti-bot); `CVE-2026-115560` sigue ausente de CISA KEV; NVD `CVE-2026-115560` referencia a `murrez/php2shell` | Debian Tracker / CISA / NVD |

## Notas

- El release del 21-oct estaba previsto para el 22-oct y se adelantó por la filtración.
- Chainguard publicó el fix en imágenes seis horas antes del release: hubo diff binario
  disponible mientras los demás esperaban. Eso explica intentos de explotación sin una PoC
  pública validada.
- CVSS: para `CVE-2026-109618`, 9.2 v4.0 (AC:H, AT:P) del vendor y 9.8 v3.1 (AC:L) de NVD (no es
  contradicción — v3.1 no puede expresar los "attack requirements"). Para `CVE-2026-115560`, CNA
  asignó `9.2 CRITICAL` (`CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/...`); el estado NVD
  es `Awaiting Analysis` sin puntuación v3.1 asignada al `2026-11-22`.
