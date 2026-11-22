# Raw lab captures

These are redacted terminal captures from the disposable lab containers used for the report.
Container IPs were replaced with `<container-ip>`; no hostnames, private addresses, credentials
or user data are included.

| File | Backs |
|---|---|
| `evidence-vuln-8426.txt` | 8.4.26 OOM/abort evidence (EVIDENCE section 2) |
| `evidence-fixed-8427.txt` | 8.4.27 control, no aborts (EVIDENCE section 2) |
| `evidence-aslr-diff.txt` | ASLR off/on leak and proof counts (EVIDENCE section 2) |
| `rce-on-aslr-on-8426.txt` | Final validation, 8.4.26 RCE, `display_errors=On`, ASLR on: 3/3 `uid=33`, stage 2 resolves `libphp` |
| `9bie-aslr-on-8run.txt` | 9bie chain, 8 runs with the container restarted before each run: 8/8 `uid=33`, 8 distinct chunk and `libphp` bases |
| `9bie-aslr-off-5run.txt` | 9bie chain, 5 runs with ASLR disabled (`setarch x86_64 -R`): 5/5 `uid=33`, 1 chunk base and 1 `libphp` base across all runs |
| `9bie-display-off-3run.txt` | 9bie chain with `display_errors=Off` and ASLR on: 0/3, every run stops at stage 1 (`HEAP_LEAK_FAILED`) |
| `ctl-8427.txt` | Final validation, 8.4.27 control, 5 runs: `HEAP_LEAK_FAILED`, no aborts |
| `ace-8427.txt` | Final validation, A/C/E on 8.4.27-fpm: RCE `uid=33` |
| `ace-8512.txt` | Final validation, A/C/E on 8.5.12-fpm: RCE `uid=33` |
| `fpm-chain-e-8426.txt` | E-OOM (FPM stale BG): gdb evidence of the `var_push` UAF, poison state and the 8.4.27 differential |
| `fpm-chain-e-encoding-8426.txt` | E-OOM (FPM stale BG): watchpoint on the allocator free-list encoding over `used_slots` (EVIDENCE section 10) |
| `fpm-rce-ub-write.txt` | E-OOM (FPM stale BG): watchpoint on `sapi_module.ub_write` = `&system`, nine `system` calls, `id` output (EVIDENCE section 10) |
| `backtraces-8511-gdb.txt` | 8.5.11 `fatal_error_backtraces` arm: zval UNDEF -> valid `IS_ARRAY_EX` (EVIDENCE section 10) |
| `opcache-differential-8426-8427.txt` | OPcache arm: compile-OOM differential, `wasted_memory=0` (EVIDENCE section 10) |
| `fixed-branches-verify.txt` | OOM/RCE harness on 8.5.12 / 8.3.36 / 8.2.35: 0/3, blocked at stage 1 (EVIDENCE section 3) |

The A/C/E and warmup matrices are summarized in `EVIDENCE.md`; their raw terminal captures are
retained in the private lab repository and are available to reviewers on request, together with
the lab harness. The earlier 12/12 and 15/15 cookie counts were withdrawn after controlled
repetitions gave 0/3 with ASLR on and 0/3 with ASLR off; the 4000-byte cookie is state-dependent.
No third-party exploit code is included here.

The full command lines and configuration are in `EVIDENCE.md` and `METHODOLOGY.md`.

## Redaccion de laboratorio

En las transcripciones de esta carpeta el nombre del host de laboratorio aparece como
`<lab-host>`, su version de kernel como `<kernel-version>` y la ruta de configuracion de
gdb como `<gdbinit>`. Son marcadores de redaccion: la salida de los comandos se conserva
tal cual, solo se retiran esos identificadores del equipo.
| `9bie-pure-off-aslr-on-10run.txt` | 9bie chain with `display_errors=Off` on 8.4.26 and ASLR on, 10 runs: the pure-off variant, every run stops at stage 1 |
| `chain-d-eg-shutdown.txt` | Chain D closed cleanly: forged `HashTable` to `zif_system`, then exit, no stale `EG(objects_store)` read |
| `chain-e-aslr-sweep-387.txt` | Chain E FPM sweep, 387 runs with ASLR on and off: success collapses with ASLR on under `KeepAlive On` |
