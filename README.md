# Bug Bounty Methodology

This is my personal collection of security testing guides built from real hunting experience. Each guide walks through how I approach a vulnerability class — from the first probe to a clean report. Everything here is manual-first, tool-assisted second.

---

## Guides

| File | What It Covers |
|------|----------------|
| [IDOR.md](IDOR.md) | Finding and exploiting insecure direct object references |
| [XSS.md](XSS.md) | Cross-site scripting — reflected, stored, DOM, and WAF bypass |
| [SQL_INJECTION.md](SQL_INJECTION.md) | SQL injection from detection to full data extraction |
| [SSRF.md](SSRF.md) | Server-side request forgery — metadata, internal network, filter bypass |

More coming: XXE, Mass Assignment, OAuth2 misconfigurations, Business Logic.

---

## Philosophy

Most scanners will find the obvious stuff. The bounties live in the logic — in the endpoints that scanners never touch, in the parameters buried in a POST body, in the second request after a normal workflow. These guides focus on thinking through a feature, not just firing payloads.

Every guide here has been used in real programs. The checklists reflect what I actually run through, not a textbook list.

---

## Setup

```bash
# Core tools
sudo apt install curl jq sqlmap ffuf nuclei

# Go tools
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/tomnomnom/waybackurls@latest

# Python
pip3 install requests jwt
```

---

## Author

Bug bounty hunter on Bugcrowd, HackerOne, YesWeHack, and Intigriti.  
GitHub: [@abdullah883](https://github.com/abdullah883)
