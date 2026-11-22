# References

[English](REFERENCES.md) · [Español](REFERENCES.es.md)

---

## Primary

- PHP advisory archive (wave 1, 2026-10-21): https://www.php.net/archive/2026.php#2026-10-21-5
- PHP preventive advisory (CVE-2026-115560, 2026-10-23): https://www.php.net/archive/2026.php#2026-10-23-1
- PHP advisory archive (wave 2: 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13, 2026-11-19):
  https://www.php.net/archive/2026.php#2026-11-19-3
- PHP 8 ChangeLog: https://www.php.net/ChangeLog-8.php
- GHSA-2026-109618: https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w
- GHSA-2026-109619: https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp
- GHSA-658j-r8rw-q6mx (CVE-2026-115560): https://github.com/php/php-src/security/advisories/GHSA-658j-r8rw-q6mx
- NVD CVE-2026-109618: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-109618
- NVD CVE-2026-109619: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-109619
- NVD CVE-2026-115560: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-115560
- MITRE CVE-2026-115560: https://cveawg.mitre.org/api/cve/CVE-2026-115560
- Openwall: https://www.openwall.com/lists/oss-security/2026/10/21/6
- oss-sec, CVE-2026-115560 informational advisory:
  https://seclists.org/oss-sec/2026/q4/359
- The Register, third PHP2Shell bug:
  https://www.theregister.com/security/2026/10/23/theres-a-third-php2shell-bug-but-it-wont-get-an-emergency-fix/
- BleepingComputer, in-the-wild exploitation timeline:
  https://www.bleepingcomputer.com/news/security/amazon-says-php2shell-exploitation-began-4-days-before-patches
- Red Hat RHSB-2026-013 (CVE-2026-109618/109619/115560):
  https://access.redhat.com/security/vulnerabilities/RHSB-2026-013
- Red Hat CVE-2026-115560 API:
  https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2026-115560.json
- Debian Security Tracker (DSA-6574-1, CVE-2026-109618/109619):
  https://security-tracker.debian.org/tracker/CVE-2026-109618
- Debian Security Tracker (DSA-6641-1, CVE-2026-115560):
  https://security-tracker.debian.org/tracker/CVE-2026-115560
- Ubuntu USN-8948-1 / USN-8948-2 (CVE-2026-109618/109619):
  https://ubuntu.com/security/notices/USN-8948-1.json
- Ubuntu CVE-2026-115560 tracker:
  https://ubuntu.com/security/cves/CVE-2026-115560.json
- CISA KEV JSON feed:
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- Siemens advisories (`ssa-166980`, `ssa-566435`, `ssa-566512` via NVD):
  https://cert-portal.siemens.com/productcert/html/ssa-166980.html
  https://cert-portal.siemens.com/productcert/html/ssa-566435.html
- PHP Foundation: https://thephp.foundation/blog/2026/10/21/todays-php-security-release-and-how-were-strengthening-php-security/
- PHP 8.4.27 NEWS: https://github.com/php/php-src/blob/PHP-8.4.27/NEWS
- PR php-src #22113 (closed without merge, 2026-11-14): https://github.com/php/php-src/pull/22113
- PR php-src #22113 diff: https://github.com/php/php-src/pull/22113.diff

## Analysis and reporting

- Wiz: https://www.wiz.io/blog/php2shell-php-rce
- Calif: https://calif.io/php2shell/
- Joint site: https://www.php2shell.com/
- Sansec: https://sansec.io/research/php2shell
- CERT-EU 2026-018: https://cert.europa.eu/publications/security-advisories/2026-018
- NCSC-NL: https://github.com/NCSC-NL/php2shell
- CISA: https://www.cisa.gov/news-events/alerts/2026/10/21/critical-vulnerabilities-php-require-immediate-patching
- Cloudflare: https://blog.cloudflare.com/php-vulnerabilities-waf-protection/
- Additional reporting: Tenable, Brandefense, watchTowr, Sophos, Abstract, Aikido, Huntress
  (timelines and exploitation status; URLs omitted to avoid stale links)

## Public PoCs

- 9bie, ASLR-bypass exploit: https://github.com/9bie/php2shell-bypass-aslr-exp
- ikow, five-chain research: https://github.com/ikow/php2shell-poc
- ikow, chain/root-cause analysis: https://github.com/ikow/php2shell-poc/blob/main/docs/ANALYSIS.md
- Anton-Barinov, community backports for PHP 5.4-8.1:
  https://github.com/Anton-Barinov/php2shell-patches
- GoldraK, A/C/E fork and scanner: https://github.com/GoldraK/php2shell-poc
- dinosn, lab-assisted: https://github.com/dinosn/php-cve-2026-10961x-lab-poc
- php2shellbt, scanner (false positive): https://github.com/pentestershell/php2shellbt
- eness, placeholder: https://github.com/eness/php2shell-CVE-2026-109618-CVE-2026-109619-PoC
- murrez, hybrid framework (109618/109619/115560; referenced by NVD in CVE-2026-115560):
  https://github.com/murrez/php2shell
- rapid7/metasploit-framework PR #22139 (`Attempt at php2shell`, open without merge as of 2026-11-22):
  https://github.com/rapid7/metasploit-framework/pull/22139

## Platform and configuration

- PHP session security: https://www.php.net/manual/en/session.security.ini.php
- PHP session configuration: https://www.php.net/manual/en/session.configuration.php
- phpredis 6.3.0 session handler (`PS_VALIDATE_SID_FUNC`):
  https://github.com/phpredis/phpredis/blob/6.3.0/redis_session.c
- Apache `mod_php`: https://httpd.apache.org/docs/2.4/mod/mod_php.html
- nginx request buffering: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_request_buffering

## Root cause and analysis (external)

- Wiz, vulnerability entry: https://www.wiz.io/vulnerability-database/cve/cve-2026-109618
- CrowdStrike, weaponization obstacles: https://www.crowdstrike.com/en-us/blog/obstacles-to-weaponizing-php2shell-likely-constrain-exploitation/
- Keysight, call-chain walkthrough: https://www.keysight.com/blogs/en/tech/nwvs/2026/10/28/inside-php2shell-understanding-cve-2026-109618-and-cve-2026-109619
- mekhalleh, ordering bug with source lines: https://github.com/mekhalleh/php2shell-advisory
- Exaforce, on the early framing: https://www.exaforce.com/blogs/php2shell-php-rce-analysis
- FranklinF25, finding sheet incl. FPM arms: https://github.com/FranklinF25/php2shell/blob/main/docs/finding-sheet.md
- NCSC-NL, operational information: https://github.com/NCSC-NL/php2shell
- Assetnote/Searchlight scanner: https://github.com/assetnote/php2shell-scanner
- CISA KEV, both CVEs added 2026-10-26: https://www.cisa.gov/news-events/alerts/2026/10/26/cisa-adds-two-known-exploited-vulnerabilities-catalog

## Notes

Third-party PoCs and quoted material remain under their own licenses. This repository does not
redistribute their exploit code.
