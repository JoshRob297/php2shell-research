# Coverage matrix

[English](COVERAGE.md) · [Español](COVERAGE.es.md)

---

## Patch state (checked 2026-11-22)

- **Latest stable releases are 8.2.36, 8.3.37, 8.4.28, 8.5.13** (announced 19 Nov, GitHub
  tags/releases 21 Nov) **and 8.6.0** (20 Nov), superseding the 21 Oct emergency releases
  (`8.2.35 / 8.3.36 / 8.4.27 / 8.5.12`). They include the fixes for `CVE-2026-115560` and ~14
  new second-wave CVEs published 19 Nov. Lab sweeps in §§1–5 were measured against `8.4.21`,
  `8.4.26`, `8.4.27`, `8.5.12`, `8.3.36`, and `8.2.35`; the November releases were not re-run in
  the lab.
- **CVE-2026-115560 (`GHSA-658j-r8rw-q6mx`) is now patched and publicly disclosed.** Published
  `2026-11-19` (`14:42Z` MITRE / `15:17Z` NVD; NVD status `Awaiting Analysis`, CNA CVSS v4.0
  `9.2 CRITICAL`). Fixed in `8.2.36`, `8.3.37`, `8.4.28`, `8.5.13`, and `8.6.0`. Still absent
  from CISA KEV as of `2026-11-22`. On earlier builds (`8.4.27 / 8.5.12`), the 23 Oct mitigation
  stands: `session.upload_progress.enabled=0`.
- **`ext/session: prevent creation of fixed sid in php_session_rfc1867` (php-src PR #22113) was
  closed without merge on `2026-11-14`**, so the fixed-SID guard recorded as absent in §3
  remains absent; `session.use_strict_mode=1` remains the required mitigation.
- **8.4.27 / 8.5.12 shipped a regression**: GH-24488, a `SimpleXMLElement` GC double free that
  ends in `zend_mm_heap corrupted`. Fixed in php-src for `8.4.28`, which shipped on `2026-11-19`.
  If a host still on `8.4.27` corrupts its heap under heavy SimpleXML use, it is not this cluster.
- **Distribution advisories (checked `2026-11-22`)**: Debian Security Tracker lists `DSA-6574-1`
  (`CVE-2026-109618/109619`) and `DSA-6641-1` (`CVE-2026-115560`) for `php8.2` and `php8.4`.
  Ubuntu published `USN-8948-1` and `USN-8948-2` (`2026-10-21`) for `CVE-2026-109618/109619`;
  `CVE-2026-115560` packages remain `needs-triage` without a published USN. Red Hat tracks the
  cluster under `RHSB-2026-013` and rates `CVE-2026-115560` `Critical` (`2026-11-19`).

Status definitions:

- **fail**: the vulnerability or chain succeeded in the tested conditions.
- **pass**: the control blocked the tested case, or the patched build did not reproduce the
  bug.
- **n/a**: the prerequisite is absent (for example, a local-only chain in a remote test).
- **not tested**: no independent measurement.

## 1. OOM / state-corruption CVEs

| Test | 8.4.21 | 8.4.26 | 8.4.27 | 8.5.12 | Notes |
|---|---|---|---|---|---|
| OOM abort / heap corruption | affected by version; not exploited | fail | pass | pass (0/3) | 8.4.27 control: 0/5, no aborts; fixed branches blocked at stage 1 |
| RCE, `display_errors=On`, ASLR on | not tested | fail (3/3) | pass (0/5) | pass (0/3) | mod_php prefork; control rerun 3/3 in the same harness |
| RCE, `display_errors=Off`, ASLR off | not tested | fail (3/3) | pass | not tested here | offset-calibrated build; fixed branches not exercised in this profile |
| RCE, `display_errors=Off`, ASLR on | not tested | **achieved 10/10** with the upstream `pure/` chain on stock 128M/150 workers (10 distinct `libphp` bases, real command execution), 0/5 on 8.4.27; our cookie-only chain 0/3 and the previous 9bie chain 0/3 | pass | not tested | 12/12 claim withdrawn; the 4000-byte cookie is state-dependent, and the 0xC8000 read needs error output for stage 1 |
| FPM session decode OOM / stale BG | not tested | deterministic UAF crash (502) verified with watchpoint; with the multipart-reclaimed struct, controlled 16-byte write to `sapi_module.ub_write` = `&system` -> command execution in the lab | not tested | not tested | CVE-2026-109619; default mechanism = allocator free-list encoding over `used_slots`; controlled variant = fake `var_dtor_entries` (ASLR off, planted 24-byte session); 8.4.27 stable (early reset) |
| Memory disclosure via cookie | not tested | partial (4000-byte cookie discloses heap pointers; session table not reachable; libphp narrowed ~1.88 MB at that read size, pinned with a `len=0xC8000` forged `zend_string` -- 9bie chain, 8/8 ASLR-on reproduced) | pass | pass (0/3) | geometry-dependent; fixed branches: leak not reproducible |
| CVE-2026-115560 (`GHSA-658j-r8rw-q6mx`) | not tested | not tested | not fixed (fixed in 8.4.28) | not tested (fixed in 8.5.13) | disclosed 2026-11-19 (CVSS 4.0 `9.2 CRITICAL`); fixed in `8.2.36 / 8.3.37 / 8.4.28 / 8.5.13 / 8.6.0` (not re-tested in lab); prior mitigation `session.upload_progress.enabled=0` |

Fixed branches 8.3.36 and 8.2.35 (same harness, 3 runs each): 0/3, blocked at stage 1 (heap
leak). Raw: `raw/fixed-branches-verify.txt`.

## 2. Request-level chains

| Chain | 8.4.26 | 8.4.27 | 8.5.12 | Remote? | Notes |
|---|---|---|---|---|---|
| A: upload-progress filename + LFI | fail | fail | fail | requires LFI | `strict=0`, `cleanup=Off`, `use_only_cookies=1` tested |
| A with `strict=1` | pass | pass | pass | requires LFI | file under chosen SID absent |
| A with `cleanup=On` + race | not tested | inconclusive (2 attempts) | not tested | requires LFI | not a formal guarantee |
| B: local `/proc/self/mem` | n/a | n/a | n/a | no | local primitive |
| C: per-directory handler mismatch + gadget | fail | fail | fail | application-level | one prefork child in the mod_php test |
| D: mod_php stale EG + forged `zend_object` spray | not tested | not tested | not tested | remote per `ikow` analysis | exploit scripts not public (paywalled); separate route from the cookie leak and E-OOM; the "route closed" conclusions do not cover it |
| D and E-OOM: OOM/state chains | public verification; E-OOM reached command execution in the lab with local prerequisites | public verification | not tested | D remote, E-OOM local in the harness | full D/E not public; the FPM controlled-write variant is in `EVIDENCE.md` section 10 |
| `PS(serializer)` across requests | pass (no stale; per-dir mismatch + OOM abort: next request uses its own INI) | pass (no stale; same test) | not tested | n/a | FPM and mod_php |

## 3. Patch and guard status

| Item | Status | Evidence |
|---|---|---|
| 8.4.27 includes the OOM/state-corruption fix | pass | `NEWS`, source diff, 0/5 control |
| 8.4.27 resets `PS(serializer)` | fail (not present; no exploitable stale measured: ini handler keeps pointer and INI paired) | source diff + per-directory abort test |
| 8.4.27 includes PR #22113 fixed-SID guard | fail (not present) | PR closed without merge (2026-11-14); source diff |
| `session.use_strict_mode=1` blocks A fixed SID | pass | lab, 8.4.26/8.4.27/8.5.12 |
| `session.use_only_cookies=1` alone blocks A | fail | A succeeded with SID only in multipart |
| `session.upload_progress.enabled=0` blocks A | not tested (expected block) | A requires the handler |
| `cleanup=On` blocks A deterministically | not proven | 2 race attempts failed; not conclusive |
| `PS(serializer)` leak across requests | pass (not observed) | h1/h2, FPM and mod_php |
| 8.5 `fatal_error_backtraces` arm | pass (not reproduced) | symbol build; zval UNDEF -> valid IS_ARRAY_EX; 0 anomalies in sweeps |
| OPcache SHM corruption | pass (not reproduced) | 8.4.26 vs 8.4.27 differential; wasted_memory=0; 8.4.27 caches valid entry |

## 4. PoC reliability

| PoC | Claim | Independent status |
|---|---|---|
| 9bie | ASLR bypass / RCE | pass in the lab with `display_errors=On` (8/8 ASLR-on, 8 distinct bases; 5/5 off, 1 base); the previous chain 0/3 with `display_errors=Off` + ASLR on; the upstream `pure/` chain **10/10** with `Off` + ASLR on on the stock 128M/150-worker profile (`raw/9bie-pure-off-aslr-on-10run.txt`); `raw/9bie-aslr-on-8run.txt`, `raw/9bie-aslr-off-5run.txt`, `raw/9bie-display-off-3run.txt`; author reports 10/10 on the stock 150-worker profile; host-layout dependent |
| ikow A/B/C | chains | readable; A/C need prerequisites; B local |
| ikow D/E | verification scripts | public; full exploits not public |
| GoldraK A/C/E scanner | 24/24 vulnerable | pass for A/C/E; does not measure OOM; 8.4.27 omitted from the table |
| dinosn | lab-assisted RCE | pass as lab-assisted; not a universal remote PoC |
| php2shellbt | scanner | fail: false positive on 8.4.27; CVEs mislabeled |
| eness | placeholder | n/a |

## 5. Deployment scope

| Layer | What was tested | Generalization |
|---|---|---|
| Official `php:8.4.26-apache` | RCE 3/3 On/ASLR on; 3/3 Off/ASLR off; cookie-only chain 0/3 Off/ASLR on, 9bie `pure/` chain 10/10 with `Off` + ASLR on at stock 128M (0/3 at 8M) | PHP-level primitive; build/allocator dependent |
| Official `php:8.4.27-apache` | 0/5 control | Patch for the OOM class |
| Nextcloud 33.0.x test deployment, PHP 8.4.21 `mod_php` | Version/config validated; RCE not executed | App-independent primitive; deployment-specific |
| FPM A/C/E | RCE with lab prerequisites | App/config-dependent |
| Other PHP applications | not tested | Expected under the same conditions; not proven |

## 6. Gaps

- The FPM stale-BG sequence was reproduced to a deterministic UAF crash (DoS); the default crash
  mechanism was measured (allocator free-list encoding). A later controlled variant (fake
  `var_dtor_entries` in the multipart-reclaimed struct) gives a 16-byte write and reached command
  execution in the lab with local prerequisites (ASLR off, planted session); the remote ASLR-on
  variant was not demonstrated.
- The 8.5 backtraces arm and the OPcache arm were tested and did not reproduce as
  memory-safety issues in the lab.
- The 12/12 and 15/15 cookie counts were withdrawn: controlled repetitions on the official image gave 0/3 (ASLR on) and 0/3 (ASLR off); the 4000-byte cookie is state-dependent.
- `Off` + ASLR-on RCE was not achieved **with our cookie-only chain**. The forged cookie
  discloses heap (id chunk base) but never the session HashTable, and at the 4000-byte read it
  narrows `libphp` to a 1.88 MB window. A larger OOB read (`len=0xC8000` forged `zend_string`)
  pins `libphp` and the 9bie chain reaches RCE with ASLR on; we replicated it 8/8 ASLR-on and
  5/5 off. What stays closed is the combination **with our cookie chain**: that channel is single-shot
  per OOM and `mod_php`-only, and there the leak and the stale-`BG(unserialize)` primitive are
  mutually exclusive. That does not bound the family: the upstream `pure/` chain does not use
  `BG(unserialize)` and closes `Off` + ASLR-on at the stock 128M geometry — 10/10 measured on
  2026-11-09, 0/5 on 8.4.27. At 8M the chain is 0/3 and needs recalibration, and the cold-start
  rate is not characterized.
- Kernel/allocator portability is not solved; public PoC results vary by host.
  `PORTABILITY.md` records the measured matrix behind that sentence: `KeepAlive On`,
  proxy buffering and an unsaturated worker pool each break the chain on their own.
- A/C/E prerequisites are application-specific; the matrix records the lab conditions, not a
  universal exploitability claim.
- The Nextcloud 33.0.x test deployment was used for configuration validation, not as the RCE
  target; no other PHP applications were tested.
- No test was performed against a production system.
