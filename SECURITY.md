# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.9.x   | ✅        |
| < 0.9   | ❌        |

## Reporting a Vulnerability

If you discover a security vulnerability in LlamaQ, **please do not open a public GitHub issue.**

Instead, please report it responsibly:

1. **Email:** Send details to the repository owner via GitHub's private messaging or the contact information on their profile.
2. **Include:** A description of the vulnerability, steps to reproduce, and any proof-of-concept code.
3. **Response time:** We aim to acknowledge reports within 48 hours and provide a fix within 7 days for critical issues.

## Security Model

LlamaQ is a security gateway designed to protect local LLM deployments. For a full description of the threat model, detection methods, and architectural design, see:

- [README.md](README.md) — Security model overview and attack vector table
- [ARCHITECTURE.md](ARCHITECTURE.md) — Deep-dive into the 4-layer inspection pipeline

## Scope

The following are **in scope** for security reports:

- Bypass of the prompt injection detection rules
- Evasion of the canary validation system
- Tarpit escape or fingerprinting
- SQLite queue corruption or injection
- TLS certificate handling issues
- Rate limiter bypass

The following are **out of scope:**

- Vulnerabilities in Ollama itself
- Social engineering attacks against human operators
- Denial of service via legitimate high-volume traffic (rate limiting is configurable)
