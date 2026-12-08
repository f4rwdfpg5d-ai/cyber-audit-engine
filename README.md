# ⚡ CYBER-AUDIT ENGINE v5.0 PRO

**Author:** Zwe Linn (`[SEC-OPS]`)  
**Language:** Python 3 (Zero External Dependencies - Standard Library Only)

A lightweight, multi-mode defensive web security & configuration auditing engine built for security analysts and developers to identify common web misconfigurations, TLS weaknesses, email spoofing risks, and exposed metadata.

---

## 🚀 Key Features (11-Phase Audit)
- **Multi-Mode Execution:** Choose between Full 11-Phase Audit, Quick SSL/Header Check, or DNS/Subdomain Recon.
- **Phase 1 - Cryptographic Audit:** Validates TLS protocol versions (`TLSv1.2`/`1.3`), cipher suites, and SSL certificate expiration.
- **Phase 2-4 - Web Hardening:** Checks for HSTS, CSP, `X-Frame-Options`, `X-Content-Type-Options`, server banner leaks, and `HttpOnly`/`Secure`/`SameSite` cookie flags.
- **Phase 5-6 - Email Security:** Queries DNS TXT records to verify `SPF` and `DMARC` anti-spoofing configurations.
- **Phase 7-8 - CORS & HTTP Methods:** Detects wildcard `Access-Control-Allow-Origin: *` policies.
- **Phase 9-10 - Recon & Exposure:** Enumerates common live subdomains and checks for accidentally exposed `.env` or `.git/config` files.
- **Phase 11 - Automated Grading & Reporting:** Calculates a Security Score (`A+` to `F`) and exports a timestamped `.txt` audit report.

---

## 🛠️ Installation & Usage

```bash
git clone https://github.com
cd cyber-audit-engine
python3 scanner.py
