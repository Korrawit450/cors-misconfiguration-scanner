# CORS Misconfiguration Scanner

A lightweight Python security auditing utility that detects Cross-Origin Resource Sharing (CORS) misconfigurations across web applications and REST APIs.

## Key Features
- **Arbitrary Origin Reflection Check:** Tests whether untrusted external origins are blindly reflected in `Access-Control-Allow-Origin` headers.
- **Credential Exposure Assessment:** Evaluates `Access-Control-Allow-Credentials: true` pairings to distinguish critical cross-origin data theft risks from low-risk public APIs.
- **Null Origin & Regex Bypass Testing:** Probes for trusted `null` origins, weak prefix/suffix domain matching, and insecure HTTP protocol downgrades.

## Installation
1. Clone the repository:
   ```bash
   git clone [https://github.com/Korrawit450/cors-misconfiguration-scanner.git](https://github.com/Korrawit450/cors-misconfiguration-scanner.git)
   cd cors-misconfiguration-scanner