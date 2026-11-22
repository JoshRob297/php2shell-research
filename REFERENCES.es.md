# Referencias y Fuentes

[English](REFERENCES.md) · [Español](REFERENCES.es.md)

---

## Fuentes Primarias

- Archivo de avisos de seguridad de PHP (ola 1, 2026-10-21): https://www.php.net/archive/2026.php#2026-10-21-5
- Aviso preventivo de PHP (CVE-2026-115560, 2026-10-23): https://www.php.net/archive/2026.php#2026-10-23-1
- Archivo de avisos de seguridad de PHP (ola 2: 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13, 2026-11-19):
  https://www.php.net/archive/2026.php#2026-11-19-3
- PHP 8 ChangeLog: https://www.php.net/ChangeLog-8.php
- GHSA-2026-109618: https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w
- GHSA-2026-109619: https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp
- GHSA-658j-r8rw-q6mx (CVE-2026-115560): https://github.com/php/php-src/security/advisories/GHSA-658j-r8rw-q6mx
- NVD CVE-2026-109618: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-109618
- NVD CVE-2026-109619: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-109619
- NVD CVE-2026-115560: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-115560
- MITRE CVE-2026-115560: https://cveawg.mitre.org/api/cve/CVE-2026-115560
- Openwall oss-security: https://www.openwall.com/lists/oss-security/2026/10/21/6
- oss-sec, aviso informativo CVE-2026-115560: https://seclists.org/oss-sec/2026/q4/359
- The Register, tercer fallo de PHP2Shell: https://www.theregister.com/security/2026/10/23/theres-a-third-php2shell-bug-but-it-wont-get-an-emergency-fix/
- BleepingComputer, línea temporal de explotación in-the-wild: https://www.bleepingcomputer.com/news/security/amazon-says-php2shell-exploitation-began-4-days-before-patches
- Red Hat RHSB-2026-013: https://access.redhat.com/security/vulnerabilities/RHSB-2026-013
- Red Hat CVE-2026-115560 API: https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2026-115560.json
- Debian Security Tracker (DSA-6574-1, CVE-2026-109618/109619): https://security-tracker.debian.org/tracker/CVE-2026-109618
- Debian Security Tracker (DSA-6641-1, CVE-2026-115560): https://security-tracker.debian.org/tracker/CVE-2026-115560
- Ubuntu USN-8948-1 / USN-8948-2 (CVE-2026-109618/109619): https://ubuntu.com/security/notices/USN-8948-1.json
- Ubuntu CVE-2026-115560 tracker: https://ubuntu.com/security/cves/CVE-2026-115560.json
- CISA KEV JSON feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- Avisos de Siemens (`ssa-166980`, `ssa-566435`, `ssa-566512` vía NVD): https://cert-portal.siemens.com/productcert/html/ssa-166980.html · https://cert-portal.siemens.com/productcert/html/ssa-566435.html
- PHP Foundation Blog: https://thephp.foundation/blog/2026/10/21/todays-php-security-release-and-how-were-strengthening-php-security/
- PHP 8.4.27 NEWS: https://github.com/php/php-src/blob/PHP-8.4.27/NEWS
- PR php-src #22113 (cerrado sin merge, 2026-11-14): https://github.com/php/php-src/pull/22113

## Informes de la Industria y Análisis

- Wiz: https://www.wiz.io/blog/php2shell-php-rce
- Calif: https://calif.io/php2shell/
- Sansec: https://sansec.io/research/php2shell
- CERT-EU 2026-018: https://cert.europa.eu/publications/security-advisories/2026-018
- NCSC-NL: https://github.com/NCSC-NL/php2shell
- CISA Alert: https://www.cisa.gov/news-events/alerts/2026/10/21/critical-vulnerabilities-php-require-immediate-patching
- Cloudflare WAF: https://blog.cloudflare.com/php-vulnerabilities-waf-protection/

## PoCs Públicas Analizadas

- 9bie, exploit con bypass de ASLR: https://github.com/9bie/php2shell-bypass-aslr-exp
- ikow, investigación de cinco cadenas: https://github.com/ikow/php2shell-poc
- Anton-Barinov, backports comunitarios para PHP 5.4-8.1: https://github.com/Anton-Barinov/php2shell-patches
- GoldraK, fork y escáner A/C/E: https://github.com/GoldraK/php2shell-poc
- dinosn, RCE asistido en lab: https://github.com/dinosn/php-cve-2026-10961x-lab-poc
- php2shellbt, escáner (falso positivo comprobado): https://github.com/pentestershell/php2shellbt
- murrez, framework híbrido (109618/109619/115560; referenciado por NVD en CVE-2026-115560): https://github.com/murrez/php2shell
- rapid7/metasploit-framework PR #22139 (`Attempt at php2shell`, abierto sin merge al 2026-11-22): https://github.com/rapid7/metasploit-framework/pull/22139

## Causa raíz y análisis (externo)

- Wiz, ficha de la vulnerabilidad: https://www.wiz.io/vulnerability-database/cve/cve-2026-109618
- CrowdStrike, obstáculos a la weaponización: https://www.crowdstrike.com/en-us/blog/obstacles-to-weaponizing-php2shell-likely-constrain-exploitation/
- Keysight, recorrido de la cadena de llamadas: https://www.keysight.com/blogs/en/tech/nwvs/2026/10/28/inside-php2shell-understanding-cve-2026-109618-and-cve-2026-109619
- mekhalleh, el bug de orden con líneas de código: https://github.com/mekhalleh/php2shell-advisory
- Exaforce, sobre el encuadre temprano: https://www.exaforce.com/blogs/php2shell-php-rce-analysis
- FranklinF25, hoja de hallazgos con los brazos FPM: https://github.com/FranklinF25/php2shell/blob/main/docs/finding-sheet.md
- NCSC-NL, información operativa: https://github.com/NCSC-NL/php2shell
- Escáner de Assetnote/Searchlight: https://github.com/assetnote/php2shell-scanner
- CISA KEV, ambas CVE agregadas el 2026-10-26: https://www.cisa.gov/news-events/alerts/2026/10/26/cisa-adds-two-known-exploited-vulnerabilities-catalog

## Notas

Las PoCs de terceros y material citado permanecen bajo sus respectivas licencias. Este repositorio no redistribuye código ejecutable de las mismas.
