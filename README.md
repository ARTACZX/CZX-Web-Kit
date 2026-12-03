<div align="center">

# CZX Web Kit

**Advanced Web Security & Reconnaissance Toolkit**

**Current version: 1.0.1** · Windows CMD, Linux, and Android Termux

A modular Python toolkit for low-impact web security assessment, DNS intelligence, HTTP inspection, TLS review, and security-configuration auditing.

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/Tests-58%20passed-2ea44f)](#development-and-tests)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20Termux-2ea44f)](#installation)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Use](https://img.shields.io/badge/Use-Authorized%20Testing-7c3aed)](#responsible-use)

</div>

---

## Overview

CZX Web Kit is a modular command-line toolkit designed to help developers, administrators, and security learners review the externally observable security posture of web properties they own or are explicitly authorized to assess.

The current release focuses on **low-impact reconnaissance and configuration checks**. It is not an exploitation framework, and it does not attempt to bypass authentication, defeat security controls, or exploit vulnerabilities.

## Features

| Module | What it examines |
|---|---|
| `dns` | Common DNS records, mail-related records, DNS configuration observations |
| `tls` | TLS certificate details, protocol support, and certificate-related findings |
| `http` | HTTP response metadata, redirects, and selected information-disclosure indicators |
| `headers` | Security response headers and selected Content Security Policy properties |
| `cookies` | Cookie attributes such as Secure, HttpOnly, and SameSite |
| `cors` | Cross-Origin Resource Sharing response behavior |

Additional project components provide target normalization, scope decisions, rate-limited HTTP requests, structured findings, and JSON/CSV report generation.

> The exact checks and their coverage depend on the target's publicly observable responses. A clean report does not prove that a system is vulnerability-free.

## Installation

### Linux / macOS

```bash
git clone https://github.com/YOUR-USERNAME/CZX-Web-Kit.git
cd CZX-Web-Kit
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### Windows 10 / 11 (Command Prompt)

1. Install Python 3.10 or newer from [python.org](https://www.python.org/downloads/windows/). During setup, enable **Add python.exe to PATH**.
2. Open Command Prompt (`cmd`) in the extracted `CZX-Web-Kit` folder.
3. Run the installer:

```bat
install_windows.bat
```

The installer creates a local `.venv` and installs the required packages. No administrator access is required.

Run the toolkit from the project folder:

```bat
czx.bat --help
czx.bat --version
czx.bat example.com --yes
czx.bat https://example.com --yes --format both
czx.bat example.com --yes --modules dns,tls,headers
```

You can also call the Python entry point directly:

```bat
.venv\\Scripts\\python.exe secrecon.py example.com --yes
```

Reports are saved to `czx_reports\\` by default. The `czx.bat` launcher works from Command Prompt and PowerShell when called as `czx.bat`; it does not modify your system-wide PATH. Run it from the project directory.

### Android Termux

```bash
pkg update -y
pkg install -y git python openssl
git clone https://github.com/YOUR-USERNAME/CZX-Web-Kit.git
cd CZX-Web-Kit
bash install_termux.sh
```

The installer creates the `czx` command in Termux's executable path. If you prefer not to install the launcher, run the script directly with Python.

## Quick start

Only scan a target after confirming that you own it or have explicit permission to assess it.

```bash
python secrecon.py example.com --yes
```

Write both supported report formats:

```bash
python secrecon.py https://example.com --yes --format both
```

Choose specific modules:

```bash
python secrecon.py example.com --yes --modules dns,tls,headers
```

Set a custom output directory and a conservative request rate:

```bash
python secrecon.py example.com --yes --rate 1 --concurrency 1 --output ./audit-results
```

On Termux, after installation:

```bash
czx example.com --yes --format both
czx --help
```

Reports are written to `czx_reports/` by default (or to the directory passed with `--output`). JSON contains the full structured assessment; CSV contains the findings table.

## Command-line options

```text
usage: czx-web-kit [-h] [--yes] [--modules MODULES] [--format {json,csv,both}]
                   [--output OUTPUT] [--timeout TIMEOUT] [--rate RATE]
                   [--concurrency CONCURRENCY] [--allowlist HOST]
                   [--denylist HOST] [--verbose] [--version] target
```

| Option | Description |
|---|---|
| `target` | Domain, IP address, or HTTP(S) URL |
| `--yes` | Confirms authorization to assess the target; required to run |
| `--modules` | Comma-separated list: `dns,tls,http,headers,cookies,cors` |
| `--format` | `json`, `csv`, or `both` |
| `--output` | Report directory |
| `--timeout` | Network timeout in seconds (1–120) |
| `--rate` | Maximum request rate (0.05–20 requests/second) |
| `--concurrency` | Maximum concurrent requests (1–10) |
| `--allowlist` | Explicitly allow an additional host; repeatable |
| `--denylist` | Deny a host or network; repeatable |
| `--verbose` | Enable verbose command output where supported |
| `--version` | Print the installed version |

The tool applies host-scope checks to requests and redirect destinations, performs a DNS-address preflight to reject private/reserved resolutions, uses GET/HEAD requests only in its shared HTTP client, and applies request-rate and concurrency limits. DNS can change between preflight and connection; use network-level egress controls when assessing untrusted targets. Some module checks may make more than one low-volume request; review the scope and authorization before running them.

## Project layout

```text
CZX-Web-Kit/
├── analysis/          # Analysis package
├── configs/           # Bundled default configuration
├── core/              # Configuration, scope, HTTP client, models, logging
├── modules/           # DNS, TLS, HTTP, headers, cookies, CORS checks
├── reports/           # Report package
├── tests/             # Unit tests
├── utils/             # Validation, formatting, and helpers
├── install_termux.sh  # Termux installer
├── install_windows.bat # Windows CMD installer
├── czx.bat             # Windows CMD launcher
├── secrecon.py        # Command-line entry point
├── requirements.txt
└── README.md
```

## Development and tests

Install dependencies, then run the test suite from the repository root:

```bash
python -m unittest discover -s tests -t . -v
```

Run a syntax compilation check:

```bash
python -m compileall -q .
```

## Responsible use

- Use CZX Web Kit only against systems you own or have explicit, written authorization to assess.
- Confirm the permitted domains, IP ranges, test window, and rate limits with the system owner.
- Do not use the tool to disrupt services, access data without permission, or test third-party infrastructure outside the agreed scope.
- Treat findings as leads for manual validation, not as proof of exploitability.
- Protect generated reports because they may contain infrastructure details.

You are responsible for complying with applicable laws, contracts, and the target owner's rules of engagement. The maintainers assume no liability for misuse.

## Limitations

- Results represent a point-in-time view from the scanner's network location.
- Authentication-dependent pages and application workflows are not assessed by default.
- CDNs, WAFs, reverse proxies, and network policies can affect observations.
- Some TLS protocol probes depend on the local OpenSSL build.
- Version-based or inferred security observations require manual confirmation.

## Contributing

Issues and pull requests are welcome. Please include reproducible steps, sanitized logs, and the affected module. Never attach credentials, API keys, private customer data, or unredacted security reports.

## License

This project is distributed under the MIT License. See [LICENSE](LICENSE).

---

<div align="center">

**CZX Web Kit** · Built for responsible security assessment.

</div>
