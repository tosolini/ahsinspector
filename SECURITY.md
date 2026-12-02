# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.0.x` (`main`) | Yes |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues or pull requests.**

Instead, please report them privately using GitHub's **Private Vulnerability Reporting**:
- Open the repository **Security** tab → **Advisories** → **Report a vulnerability**:
  `https://github.com/tosolini/ahsinspector/security/advisories/new`

Please include:
- A clear description of the issue and potential impact (e.g., parser crash/DoS on malformed `.ahs`, SSRF in AI diagnostics, container/Nginx config, XSS).
- Steps to reproduce or a minimal proof-of-concept (**do not** attach real customer `.ahs` logs containing serial numbers, hostnames, or `CUST_INFO.DAT`).
- Any suggested remediation if known.

You can expect an initial acknowledgment within **72 hours** and status updates as a fix is prepared and validated.

## Security Design Notes

- Uploaded `.ahs` files are parsed inside ephemeral temporary directories and deleted immediately after analysis.
- AI Diagnostics is disabled server-side by default (`ENABLE_AI_DIAGNOSTICS=false`, returning HTTP `403`).
- Both runtime containers run as non-root users (`appuser` for backend, unprivileged `nginx` for frontend) with strict HTTP security headers and a `connect-src 'self'` Content Security Policy.
