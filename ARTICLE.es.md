# Por qué las cadenas de php2shell sobreviven en `php -S` y caen detrás de FPM y un proxy
[English](ARTICLE.md) · [Español](ARTICLE.es.md)

Las demostraciones públicas de `php2shell` parecen fiables frente a un servidor PHP persistente y fallan detrás de un proxy inverso y PHP-FPM. Las mediciones sobre `php:8.4.26-apache`, `php:8.4.26-fpm` y entornos persistentes revelan una brecha arquitectónica, no azarosa. Tres mecanismos deciden si un aborto por falta de memoria (OOM) ejecuta código o colapsa en errores HTTP 502 y respuestas limpias: el buffering del proxy junto con `KeepAlive On`, el aislamiento por caída en FPM (`exit 70`) unido al contrato de salida FastCGI, y la frontera entre la cabecera de `EG(objects_store)`, `object_buckets` y ASLR.

## Workers persistentes frente a FPM detrás de un proxy

Las primitivas OOM al arranque (`CVE-2026-109618` y `CVE-2026-109619`) exigen que el estado sobreviva a una petición abortada en el mismo worker ([`COVERAGE.md`](COVERAGE.md) §§1–2). Los workers persistentes —Apache `mod_php` prefork o el servidor CLI (`php -S`)— siguen vivos tras un OOM de arranque (`raw/chain-d-eg-shutdown.txt`), permitiendo que la petición siguiente lea estado residual del heap o de sesión ([`PORTABILITY.md`](../PORTABILITY.md); [`COVERAGE.md`](../COVERAGE.md) §§1, 5).

PHP-FPM detrás de Nginx rompe esa condición en el proxy, el proceso y el asignador.

## 1. `KeepAlive On` y el buffering del proxy rompen el emparejamiento

En pools multi-worker sin saturar, la segunda petición cae en otro hijo y la cadena falla. En [`PORTABILITY.md`](PORTABILITY.md), `php:8.4.26-apache` (`memory_limit=8M`, `display_errors=On`, 4 workers) sin saturación arroja **0/3** y cero abortos. Retener `N-1` workers con conexiones lentas restaura el emparejamiento: **6/6 PROOF** con 4 workers (24 abortos), **4/4 PROOF** con 8 workers (16 abortos) y **3/3 PROOF** con 16 workers (12 abortos) ([`PORTABILITY.md`](../PORTABILITY.md), punto 3).

Interponer Nginx delante de 4 workers expone dos controles ajenos a PHP que rompen el emparejamiento:

- **Buffering del proxy (`0/1`)**: Con el buffering de Nginx apagado y entrega por goteo de 64 KB, la cadena logra **3/3 PROOF** (12 abortos) ([`PORTABILITY.md`](PORTABILITY.md), tabla y punto 4). Encender el **buffering** cae a **0/1** ([`PORTABILITY.md`](../PORTABILITY.md)). El proxy absorbe el cuerpo entrante antes de reenviarlo y la conexión nunca retiene al worker en el estado que el emparejamiento OOM exige ([`PORTABILITY.md`](../PORTABILITY.md), punto 4). El mecanismo medido opera sobre el flujo entrante; atribuir el `0/1` al reensamblado de respuesta carece de respaldo y queda como **hipótesis** no medida.
- **`KeepAlive On` (`0/5`)**: Activar `KeepAlive On` frente al perfil de 4 workers falla **0/5** pese a 20 abortos ([`PORTABILITY.md`](PORTABILITY.md), tabla y punto 5). Las conexiones persistentes alteran el reparto entre peticiones consecutivas e impiden aterrizar en el worker corrompido. [`PORTABILITY.md`](../PORTABILITY.md) destaca `KeepAlive On` como la mitigación más barata de la matriz porque reside fuera de PHP.

Los límites de cuerpo también filtran el alcance. Con `Content-Length`, `post_max_size` —no `memory_limit`— decide el OOM: con `512M`, un campo de 12 MB da **0/3** (0 abortos) y uno de 480 MB da **1/1 PROOF** (4 abortos) ([`PORTABILITY.md`](PORTABILITY.md), punto 1). `mod_php` sin parchear omite `post_max_size` en cuerpos `chunked`, dejando que 70 MB disparen el OOM bajo `128M`/`8M` (`raw/chain-d-eg-shutdown.txt`; [`COVERAGE.md`](../COVERAGE.md) §1). FPM rechaza cuerpos chunked sin `CONTENT_LENGTH` y Nginx aplica su propio límite antes ([`COVERAGE.md`](../COVERAGE.md) §1).

## 2. Aislamiento por caída (`exit 70`) y separación de salida en FPM

Cuando el tráfico alcanza FPM, el aislamiento de procesos y el contrato FastCGI cortan el canal de fuga y la salida síncrona.

Los SAPIs persistentes (`php -S` y `mod_php`) devuelven HTTP 500 o un `Set-Cookie` alterado tras el OOM manteniendo vivo al worker (`raw/chain-d-eg-shutdown.txt`; `raw/rce-on-aslr-on-8426.txt`). En PHP-FPM 8.4.26, un OOM de arranque con campo de progreso mata al hijo: el log registra **`child exited with code 70`** y Nginx devuelve **HTTP 502** (`raw/fpm-chain-e-8426.txt`). La muerte del proceso destruye el identificador obsoleto antes de crear un reemplazo con `zend_mm_heap` limpio, cerrando la fuga por cookie ([`COVERAGE.md`](COVERAGE.md) §§1, 6).

La variante de OOM al decodificar (`CVE-2026-109619`, Cadena E) sobrevive en un worker FPM único cuando la decodificación agota memoria y deja `BG(unserialize)` en `level=1` con puntero colgante (`raw/fpm-chain-e-8426.txt`; [`CHAIN-E.md`](CHAIN-E.md)). Aun así, FastCGI bloquea la explotación remota en dos frentes:

1. **Corrupción de lista libre**: En la ruta por defecto (`raw/fpm-chain-e-encoding-8426.txt`), Zend MM recicla el bloque de 12 KB en el bin 16 y escribe un puntero codificado (`bswap`) sobre `used_slots`. El siguiente decode lo lee como índice, dispara `SIGSEGV` en `var_push` y cae con **502** ([`CHAIN-E.md`](CHAIN-E.md); [`COVERAGE.md`](../COVERAGE.md) §6).
2. **Desincronización SAPI**: En la sobrescritura controlada de `sapi_module.ub_write` en laboratorio (`raw/fpm-rce-ub-write.txt`; [`CHAIN-E.md`](CHAIN-E.md) §"The post-exec desynchronisation"), sustituir el escritor por `system()` rompe el contrato de PHP. El motor espera bytes escritos; `system()` devuelve el estado de salida (`rax = 0`). La capa SAPI interpreta cero bytes como desconexión, llama a `php_handle_aborted_connection` y Nginx responde **502** ([`CHAIN-E.md`](../CHAIN-E.md)). Frente a `php -S`, donde la cadena escribe stdout al socket HTTP ([`COVERAGE.md`](../COVERAGE.md) §5), FPM corta la respuesta y obliga a desacoplar en segundo plano ([`CHAIN-E.md`](../CHAIN-E.md)).

## 3. El mito de `EG(objects_store)`, `object_buckets` y el barrido de 387 iteraciones

Una explicación frecuente de la Cadena D afirma que el arranque abortado deja un `EG(objects_store)` obsoleto. [`CHAIN-D.md`](CHAIN-D.md) midió `php_request_shutdown` en `php:8.4.26-apache` (`mod_php`, prefork, `128M`, un worker) tras un GET (`200`), un OOM chunked de 70 MB (`500`) y otro GET (`200`) (`raw/chain-d-eg-shutdown.txt`). En los tres cierres, el puntero del store, el siguiente slot libre (`top=1`, handle 0 reservado), capacidad (`1024`), lista libre (`-1`), primeras entradas (cero), `current_execute_data` y `vm_stack` fueron **idénticos** (`raw/chain-d-eg-shutdown.txt`; [`CHAIN-D.md`](../CHAIN-D.md)). La tesis de cabecera `EG(objects_store)` obsoleta cae ([`CHAIN-D.md`](../CHAIN-D.md); [`COVERAGE.md`](../COVERAGE.md) §2).

[`CHAIN-D.md`](CHAIN-D.md) separa la cabecera del arreglo **`object_buckets`**. Como `raw/chain-d-eg-shutdown.txt` inspeccionó solo la cabecera y primeras entradas con el store vacío, deja abierta la reutilización de `object_buckets`. El trabajo externo citado en [`CHAIN-D.md`](../CHAIN-D.md) (`segfo`, `cookie-bakery` y el parche sobre `object_buckets`) apunta a un use-after-free de `object_buckets` funcional con **ASLR apagado**, que exige un leak para **ASLR activo** ([`CHAIN-D.md`](../CHAIN-D.md)). Como **hipótesis**, `object_buckets` sigue abierta en workers persistentes con fuga de memoria, mientras que en FPM `exit 70` y el bin 16 impiden reutilizarla.

Esta distinción aclara `raw/chain-e-aslr-sweep-387.txt`. Lejos de medir `object_buckets` o una comparativa ASLR on/off, `raw/chain-e-aslr-sweep-387.txt` audita `aslr_sweep` de la Cadena E en `phpdebug:8.4.26-fpm` (`pm = static`, un worker, tras Nginx) con ASLR activo (`randomize_va_space = 2`) ([`CHAIN-E.md`](CHAIN-E.md) §"The sweep, measured"). Envía parámetros simples de formulario sin cuerpo multipart forjado ni aritmética de direcciones (`raw/chain-e-aslr-sweep-387.txt`). Su comprobación por defecto da falso positivo en página 0 en `0.01 s` por coincidir con `"OK"`. Exigiendo salida de comando (`uid=` y `gid=`), **387 iteraciones dan 387 HTTP 200, 0 aciertos y 0 caídas en `0.34 s`** (`raw/chain-e-aslr-sweep-387.txt`; [`CHAIN-E.md`](../CHAIN-E.md)).

La Cadena E funciona en laboratorio con **ASLR apagado** (`raw/fpm-rce-ub-write.txt`) porque bases fijas permiten que destructores alineados a 16 bytes —con una sesión plantada de 24 bytes— sobrescriban `sapi_module.ub_write` ([`CHAIN-E.md`](CHAIN-E.md); [`COVERAGE.md`](../COVERAGE.md) §§1, 6). Con **ASLR activo**, la fragmentación del bin 16 y bases desconocidas causan DoS `502` (`raw/fpm-chain-e-encoding-8426.txt`), sin barrido que lo sortee ([`CHAIN-E.md`](../CHAIN-E.md)). Incluso en `mod_php` (`display_errors=Off`, ASLR activo), la fiabilidad depende de calibración `128M`: `pure/` logra **10/10** (`raw/9bie-pure-off-aslr-on-10run.txt`), mientras la 9bie previa falla **0/3** (`raw/9bie-display-off-3run.txt`) y `8M` falla **0/3** ([`PORTABILITY.md`](../PORTABILITY.md); [`COVERAGE.md`](../COVERAGE.md) §6).

## Correcciones del fabricante

PHP `8.4.27` (`8.2.35`, `8.3.36`, `8.5.12`) cierra la clase de OOM y corrupción de estado en `mod_php` (**0/5** en `raw/ctl-8427.txt`; **0/3** en ramas fijas en `raw/fixed-branches-verify.txt`) y FPM (`200` estable en `raw/fpm-chain-e-8426.txt`). Las versiones `8.2.36`, `8.3.37`, `8.4.28`, `8.5.13` y `8.6.0` corrigen `CVE-2026-115560` ([`COVERAGE.md`](COVERAGE.md) §§1, 3).

## Alcance ético

Las mediciones se realizaron en contenedores desechables sobre loopback para verificación defensiva, nunca contra producción. No aplique estas técnicas sin autorización escrita explícita; consulte [`SECURITY.md`](SECURITY.md) para divulgación y uso responsable.
