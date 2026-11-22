# Disclosure timeline (UTC)

[English](TIMELINE.md) · [Español](TIMELINE.es.md)

Compiled from public sources, with our own lab events marked as such. The purpose is to make
the order of events checkable: several claims in circulation only make sense against it.

| Date/time | Event | Source |
|---|---|---|
| 2026-08-11 | Calif reports the first bug; OpenAI reports the same root cause the same day | PHP Foundation |
| 2026-08-24 | Wiz reports its findings | Wiz |
| 2026-09-21 | PHP acknowledges the reports and starts the coordinated fix | Wiz |
| 2026-10-20 15:00 | CVE ids leak with the wrong time and a CVSS 10.0 | PHP Foundation |
| 2026-10-20 19:30 | PHP moves the pre-notice up and the release from the 22nd to the 21st | php.net archive |
| 2026-10-21 03:02 | Cloudflare publishes preventive WAF rules | Cloudflare |
| 2026-10-21 07:41 | Chainguard ships images with the fix, before the release | PHP Foundation |
| 2026-10-21 07:43 | Cloudflare reports the first attacks | Sansec / Cloudflare |
| 2026-10-21 11:35 | Hadrian reports exploitation "at scale" through upload progress | Brandefense |
| 2026-10-21 14:00 | Coordinated release: 8.2.35, 8.3.36, 8.4.27, 8.5.12 | php.net |
| 2026-10-21 14:17 | NVD registers both CVEs (`CVE-2026-109618`, `CVE-2026-109619`) | NVD |
| 2026-10-21 13:56 / 15:33 | Ubuntu publishes `USN-8948-1` and `USN-8948-2` for `CVE-2026-109618/109619` (`php8.1/8.3/8.5` and ESM `5..7.4`) | Canonical / Ubuntu |
| 2026-10-21 19:36 | **Our Nextcloud is remediated to 8.4.27** | this project |
| 2026-10-21 20:30 | Huntress: no exploitation in its partner base | Brandefense |
| 2026-10-21 21:03 | CISA KEV still does not list either CVE | CISA |
| 2026-10-22 | **Lab:** RCE 3/3 on `php:8.4.26-apache`, `display_errors=On`, ASLR on | this project |
| 2026-10-22 | **Lab:** RCE 3/3 with `display_errors=Off` and ASLR off | this project |
| 2026-10-22 | Amazon Threat Intelligence: first exploitation attempts on 17 Oct, four days before the patch, from anonymising networks | BleepingComputer |
| 2026-10-22 | **Lab:** the forged cookie leaks heap and narrows `libphp` to a 1.88 MB window; the session HashTable stays out of reach | this project |
| 2026-10-22 | **Lab, FPM:** chain E reproduced (cross-request `BG(unserialize)` UAF, deterministic 502); 8.4.27 closes it | this project |
| 2026-10-22 | **Lab, FPM:** 16-byte write and RIP at `zend_error_cb = &system` confirmed; the argument was still missing | this project |
| 2026-10-22 | `CVE-2026-115560` reserved in MITRE/CVE | MITRE |
| 2026-10-23 | **Lab, FPM:** full RCE — `sapi_module.ub_write = &system` runs `id` as www-data, with ASLR off and a planted 24-byte session | this project |
| 2026-10-23 | PHP publishes an informational advisory for a third issue, **CVE-2026-115560**; no fix in the emergency releases, mitigation `session.upload_progress.enabled=0` | php.net / oss-sec |
| 2026-10-24 | **Lab:** the cookie leak does not exist on FPM (A kills the worker, exit 70); on `mod_php` the leak and the dangling `BG(unserialize)` primitive are mutually exclusive — the Off + ASLR-on route is closed on both paths | this project |
| 2026-10-24 | **Lab:** `post_max_size` bypass with chunked confirmed (ikow's chain D claim): 30 MB chunked parses whole, 70 MB chunked OOMs during request startup at 128M/8M | this project |
| 2026-10-26 | **CISA adds both CVEs to KEV**, federal due date 29 Oct | CISA |
| 2026-10-27 | Press confirms exploitation and the three-day deadline for agencies | The Register |
| 2026-10-28 | KEV adds CVE-2026-46300 (Linux kernel), documented as chainable with this pair to reach root (due 31 Oct) | CISA |
| 2026-11-09 | Historical snapshot (`v1.14.0`): latest stable at that date was 8.4.27 / 8.5.12 (8.4.28 and 8.5.13 in RC1) with CVE-2026-115560 unpatched | this project (`v1.14.0`) |
| 2026-11-13 | `rapid7/metasploit-framework#22139` PR opened (`Attempt at php2shell`); remains open without merge as of `2026-11-22` | GitHub |
| 2026-11-14 23:23 | `php-src` PR `#22113` (`fixed sid` in `php_session_rfc1867`) **closed without merge** (`merged_at: null`) | php-src |
| 2026-11-18 | NCSC-NL updates operational tracking (`NCSC-NL/php2shell`: 976 products tracked, 211 vulnerable, 218 fixed; pushed `2026-11-19`) | NCSC-NL |
| 2026-11-19 | **Second PHP wave:** PHP Group announces `8.2.36`, `8.3.37`, `8.4.28`, `8.5.13` (GitHub tags/releases `2026-11-21`), patching `CVE-2026-115560` (`GHSA-658j-r8rw-q6mx`) and ~14 new CVEs (`14:05Z..14:08Z`) | php.net / php-src |
| 2026-11-19 14:41–15:17 | `CVE-2026-115560` officially published (`14:42Z` MITRE, `15:17Z` NVD; CNA CVSS v4.0 `9.2 CRITICAL`); Red Hat rates it `Critical` (`14:41Z`); Ubuntu marks packages `needs-triage` (`14:00Z`) | MITRE / NVD / Red Hat / Ubuntu |
| 2026-11-20 | PHP `8.6.0` released; NVD updates `CVE-2026-109618` / `CVE-2026-109619` (referencing Siemens advisories `ssa-166980`, `ssa-566435`, `ssa-566512`) | php.net / NVD / Siemens |
| 2026-11-22 | **Cutoff (`v1.15.0`):** Debian Security Tracker lists `DSA-6574-1` (`109618/109619`) and `DSA-6641-1` (`115560`) for `php8.2/8.4` (exact Debian web date unverified due to anti-bot challenge); `CVE-2026-115560` not in CISA KEV; NVD `CVE-2026-115560` references `murrez/php2shell` | Debian Tracker / CISA / NVD |

## Notes

- The Oct 21 release was planned for 22 Oct and moved up because of the leak.
- Chainguard shipped the fix in images six hours before the release, so a binary diff was
  available while everyone else waited. That explains exploitation attempts without a validated
  public PoC.
- CVSS: for `CVE-2026-109618`, 9.2 v4.0 (AC:H, AT:P) from the vendor, 9.8 v3.1 (AC:L) from NVD
  (not a contradiction — v3.1 cannot express "attack requirements"). For `CVE-2026-115560`, CNA
  assigned `9.2 CRITICAL` (`CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/...`); NVD status
  is `Awaiting Analysis` with no v3.1 score yet as of `2026-11-22`.
