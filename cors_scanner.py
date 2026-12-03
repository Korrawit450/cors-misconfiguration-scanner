import sys
import requests
from urllib.parse import urlparse
from colorama import Fore, Style, init

init(autoreset=True)

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CORS-Audit-Scanner/1.0"


def normalize_url(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def format_severity(level: str) -> str:
    colors = {
        "CRITICAL": Fore.RED + Style.BRIGHT,
        "HIGH": Fore.RED,
        "MEDIUM": Fore.YELLOW,
        "INFO": Fore.CYAN,
    }
    return f"{colors.get(level, '')}[{level:<8}]{Style.RESET_ALL}"


def build_test_origins(target_url: str) -> list:
    parsed = urlparse(target_url)
    host = parsed.netloc.split(":")[0]
    scheme = parsed.scheme

    return [
        ("Arbitrary Origin Reflection", "https://evil-attacker.example"),
        ("Null Origin Trust", "null"),
        ("Prefix Bypass (Weak Regex)", f"https://{host}.evil-attacker.example"),
        ("Suffix Bypass (Weak Regex)", f"https://attacker-{host}"),
        ("Insecure HTTP Downgrade", f"http://{host}") if scheme == "https" else None,
    ]


def test_cors(target_url: str):
    target_url = normalize_url(target_url)
    test_cases = [tc for tc in build_test_origins(target_url) if tc is not None]

    print(f"\n{Fore.CYAN}=== CORS Misconfiguration Scanner ==={Style.RESET_ALL}")
    print(f"Target URL: {Style.BRIGHT}{target_url}{Style.RESET_ALL}\n")

    findings = []

    for test_name, origin_payload in test_cases:
        headers = {
            "User-Agent": USER_AGENT,
            "Origin": origin_payload,
        }
        try:
            response = requests.get(target_url, headers=headers, timeout=10, allow_redirects=True)
        except requests.exceptions.RequestException as e:
            print(f"{Fore.RED}[!] Connection error during '{test_name}': {e}{Style.RESET_ALL}")
            sys.exit(1)

        acao = response.headers.get("Access-Control-Allow-Origin", "").strip()
        acac = response.headers.get("Access-Control-Allow-Credentials", "").strip().lower()
        allows_creds = acac == "true"

        if not acao:
            continue

        # 1. ตรวจสอบการสะท้อน Origin แปลกปลอมหรือ null
        if acao == origin_payload:
            if allows_creds:
                severity = "CRITICAL" if origin_payload != "null" else "HIGH"
                msg = (
                    f"{test_name}: Reflected '{origin_payload}' WITH "
                    f"Access-Control-Allow-Credentials: true (Account/data takeover risk)."
                )
            else:
                severity = "MEDIUM"
                msg = (
                    f"{test_name}: Reflected '{origin_payload}' without credentials. "
                    f"Verify if endpoint exposes sensitive unauthenticated data."
                )
            findings.append((severity, origin_payload, acao, str(allows_creds), msg))

        # 2. ตรวจสอบ Wildcard (*)
        elif acao == "*":
            if allows_creds:
                findings.append((
                    "HIGH", origin_payload, acao, "true",
                    "Misconfiguration: Wildcard '*' paired with Access-Control-Allow-Credentials: true."
                ))
            else:
                # บันทึก Wildcard แค่ครั้งเดียวเพื่อไม่ให้ซ้ำซ้อน
                if not any(f[2] == "*" for f in findings):
                    findings.append((
                        "INFO", origin_payload, acao, "false",
                        "Permissive Wildcard ('*') detected. Safe only for strictly public, non-sensitive APIs."
                    ))

    if not findings:
        print(f"{Fore.GREEN}[+] PASS: No exploitable CORS misconfigurations detected.{Style.RESET_ALL}\n")
        return

    print(f"{'Severity':<10} | {'Origin Sent':<32} | {'ACAO Returned':<28} | {'Creds'}")
    print("-" * 90)
    for severity, sent, returned, creds, _ in findings:
        print(f"{format_severity(severity)} | {sent:<32} | {returned:<28} | {creds}")
    print("-" * 90)

    print(f"\n{Fore.CYAN}=== Detailed Assessment ==={Style.RESET_ALL}")
    for severity, _, _, _, msg in findings:
        print(f"  {format_severity(severity)} {msg}")
    print()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python cors_scanner.py <target-url>")
        print("Example: python cors_scanner.py https://api.example.com/v1/profile")
        sys.exit(1)

    test_cors(sys.argv[1])