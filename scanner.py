import socket
import ssl
import urllib.request
import urllib.error
import json
import sys
import time
from datetime import datetime

G, R, Y, C, M, W, B, RST = '\033[92m', '\033[91m', '\033[93m', '\033[96m', '\033[95m', '\033[97m', '\033[1m', '\033[0m'

SCORE = 100
REPORT = []

def log(msg, raw_msg):
    print(msg)
    REPORT.append(raw_msg)

def show_banner():
    print(f"""{C}{B}
  ╔══════════════════════════════════════╗
  ║   ⚡ CYBER-AUDIT ENGINE v5.0 PRO ⚡  ║
  ╠══════════════════════════════════════╣
  ║   {G}AUTHOR : ZWE LINN  [SEC-OPS]{C}       ║
  ║   {W}GITHUB : github.com{C}   ║
  ╚══════════════════════════════════════╝
{M}   >> MULTI-MODE WEB SECURITY & CONFIG AUDITOR <<
{W}   [!] AUTHORIZED DEFENSIVE AUDIT ONLY [!]
{RST}""")

def clean_domain(raw):
    c = raw.strip().lower().replace("https://", "").replace("http://", "")
    return c.split("/")[0]
def audit_ssl(domain):
    global SCORE
    log(f"\n{C}[*] PHASE 1: TLS/SSL CRYPTOGRAPHIC AUDIT{RST}", "\n[PHASE 1: TLS/SSL]")
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                tls = ssock.version()
                if tls in ["TLSv1", "TLSv1.1"]:
                    SCORE -= 15
                    log(f"  {R}[CRIT]{RST} Weak TLS: {tls}", f"[CRIT] Weak TLS: {tls}")
                else:
                    log(f"  {G}[PASS]{RST} TLS Protocol: {tls} ({ssock.cipher()[0]})", f"[PASS] TLS: {tls}")
                cert = ssock.getpeercert()
                exp = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                days = (exp - datetime.utcnow()).days
                if days < 14: SCORE -= 10
                log(f"  {G}[INFO]{RST} Cert Expires: {exp.strftime('%Y-%m-%d')} ({days}d left)", f"[INFO] Expires: {days}d")
    except Exception as e:
        SCORE -= 20
        log(f"  {R}[ERR]{RST}  SSL Failed: {e}", f"[ERR] SSL Failed: {e}")

def audit_web(domain):
    global SCORE
    ctx = ssl.create_default_context()
    log(f"\n{C}[*] PHASE 2-4: HEADERS, TECH & COOKIES{RST}", "\n[PHASE 2-4: WEB CONFIG]")
    try:
        req = urllib.request.Request("https://" + domain, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=8, context=ctx) as res:
            h = res.headers
            for k in ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"]:
                if h.get(k):
                    log(f"  {G}[PASS]{RST} {k}", f"[PASS] {k}")
                else:
                    SCORE -= 5
                    log(f"  {R}[VULN]{RST} Missing {k}", f"[VULN] Missing {k}")
            for l in ["Server", "X-Powered-By", "X-AspNet-Version"]:
                if h.get(l):
                    SCORE -= 3
                    log(f"  {Y}[WARN]{RST} Exposed {l}: {h.get(l)}", f"[WARN] {l}: {h.get(l)}")
            cookies = h.get_all("Set-Cookie")
            if cookies:
                for c in cookies:
                    cn = c.split("=")[0]
                    miss = [f for f in ["secure", "httponly", "samesite"] if f not in c.lower()]
                    if miss:
                        SCORE -= 5
                        log(f"  {R}[VULN]{RST} Cookie '{cn}' lacks {miss}", f"[VULN] Cookie {cn} lacks {miss}")
            else:
                log(f"  {G}[INFO]{RST} No root cookies issued.", "[INFO] No cookies")
            return h
    except Exception as e:
        log(f"  {R}[ERR]{RST}  HTTP Failed: {e}", f"[ERR] HTTP Failed: {e}")
        return None
def audit_recon_and_dns(domain, headers):
    global SCORE
    ctx = ssl.create_default_context()
    log(f"\n{C}[*] PHASE 5-6: DNS EMAIL SECURITY (SPF/DMARC){RST}", "\n[PHASE 5-6: DNS & EMAIL]")
    for sub, tag in [(domain, "v=spf1"), (f"_dmarc.{domain}", "v=DMARC1")]:
        try:
            url = f"https://dns.google{sub}&type=TXT"
            with urllib.request.urlopen(url, timeout=6, context=ctx) as r:
                ans = str(json.loads(r.read().decode()).get("Answer", ""))
                if tag in ans:
                    log(f"  {G}[PASS]{RST} {tag} record active.", f"[PASS] {tag} ok")
                else:
                    SCORE -= 7
                    log(f"  {R}[VULN]{RST} Missing {tag} (Spoofing Risk)", f"[VULN] Missing {tag}")
        except Exception as e:
            log(f"  {Y}[WARN]{RST} DNS Query error: {e}", f"[WARN] DNS error")

    log(f"\n{C}[*] PHASE 7-8: CORS & HTTP METHODS{RST}", "\n[PHASE 7-8: CORS & METHODS]")
    if headers and headers.get("Access-Control-Allow-Origin") == "*":
        SCORE -= 10
        log(f"  {R}[VULN]{RST} Wildcard CORS (*) Enabled!", "[VULN] Wildcard CORS (*)")
    else:
        log(f"  {G}[PASS]{RST} CORS policy restricted.", "[PASS] CORS safe")

    log(f"\n{C}[*] PHASE 9-10: SUBDOMAINS & SENSITIVE FILES{RST}", "\n[PHASE 9-10: RECON & FILES]")
    for s in ["www", "mail", "api", "dev", "staging", "admin", "portal"]:
        try:
            ip = socket.gethostbyname(f"{s}.{domain}")
            log(f"  {G}[LIVE]{RST} {s}.{domain} -> {ip}", f"[LIVE] {s}.{domain}")
        except Exception:
            pass
    for f in ["/.env", "/.git/config", "/phpinfo.php", "/backup.zip", "/robots.txt"]:
        try:
            req = urllib.request.Request(f"https://{domain}{f}", headers={'User-Agent': 'Mozilla/5.0'})
            with urllib.request.urlopen(req, timeout=5, context=ctx) as r:
                body = r.read(200).decode(errors="ignore").lower()
                if r.status == 200 and f != "/robots.txt" and "<html" not in body:
                    SCORE -= 20
                    log(f"  {R}[CRIT]{RST} EXPOSED: {f}", f"[CRIT] EXPOSED: {f}")
                elif r.status == 200:
                    log(f"  {G}[INFO]{RST} Found {f}", f"[INFO] Found {f}")
        except Exception:
            pass

def save_report(domain):
    final_score = max(0, SCORE)
    grade = "A+" if final_score >= 90 else "B" if final_score >= 80 else "C" if final_score >= 65 else "D" if final_score >= 50 else "F"
    col = G if final_score >= 80 else Y if final_score >= 65 else R
    log(f"\n{C}[*] PHASE 11: FINAL SECURITY GRADE{RST}", "\n[PHASE 11: GRADE]")
    log(f"  {B}Score:{RST} {col}{final_score}/100 (Grade: {grade}){RST}", f"Score: {final_score}/100 ({grade})")
    fname = f"report_{domain.replace('.', '_')}.txt"
    with open(fname, "w") as rf:
        rf.write(f"CYBER-AUDIT v5.0 REPORT | Author: Zwe Linn\nTarget: {domain}\nTime: {datetime.now()}\n" + "\n".join(REPORT))
    print(f"  {M}[SAVED]{RST} Report: {W}{fname}{RST}\n")

if __name__ == "__main__":
    show_banner()
    print(f"{C}Select Scan Mode:{RST}")
    print(f"  {G}[1]{RST} Full 11-Phase Deep Audit (Recommended)")
    print(f"  {G}[2]{RST} Quick SSL & Header Check")
    print(f"  {G}[3]{RST} Recon, DNS & Subdomain Scan Only\n")
    mode = input(f"{Y}[?] Choose Mode (1-3): {W}").strip()
    t = clean_domain(input(f"{Y}[?] Enter Authorized Target Domain: {W}"))
    if not (t and "." in t):
        print(f"{R}[!] Invalid Domain.{RST}")
        sys.exit()
    try:
        ip = socket.gethostbyname(t)
        log(f"\n{M}[+] Target:{RST} {W}{t}{RST} ({G}{ip}{RST})", f"Target: {t} ({ip})")
        if mode == "2":
            audit_ssl(t)
            audit_web(t)
        elif mode == "3":
            audit_recon_and_dns(t, None)
        else:
            audit_ssl(t)
            h = audit_web(t)
            audit_recon_and_dns(t, h)
        save_report(t)
    except Exception as e:
        print(f"{R}[!] DNS Failed: {e}{RST}")
