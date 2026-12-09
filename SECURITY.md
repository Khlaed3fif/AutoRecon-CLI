# Security Policy

## Supported Versions

Only the latest minor release line of AutoRecon-CLI receives security fixes.

| Version | Supported          |
| ------- | ------------------ |
| 1.5.x   | :white_check_mark: |
| < 1.5   | :x:                |

If you are on an older version, upgrade to the latest `1.5.x` release before reporting an issue.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Report them privately through GitHub's security advisory form:

**https://github.com/Khlaed3fif/AutoRecon-CLI/security**

(Open the **Security** tab → **Report a vulnerability**.)

Please include as much of the following as you can:

- A clear description of the vulnerability and its potential impact
- The affected version (`python autorecon.py --version`) and your OS / Python version
- Step-by-step instructions to reproduce the issue
- The exact command used and any relevant output, logs, or proof-of-concept
- Any suggested fix or mitigation, if you have one

### What to expect

- **Acknowledgment:** within **48–72 hours** of your report.
- **Assessment:** I will confirm the issue, determine its severity, and keep you updated on progress.
- **Fix:** confirmed vulnerabilities will be patched promptly and released as a new `1.3.x` version.
- **Credit:** with your permission, you will be credited in the release notes once a fix is published.

Please give reasonable time for a fix to be released before disclosing the issue publicly.

## Authorized Use Disclaimer

AutoRecon-CLI is intended **strictly for authorized security testing and educational purposes**.

- Only scan systems and domains that you own or have **explicit written permission** to test.
- Unauthorized scanning may violate laws and regulations in your jurisdiction, as well as the terms of service of target networks and hosting providers.
- The author assumes **no liability** for misuse of this tool or for any damage caused by it. You are solely responsible for ensuring your use complies with all applicable laws.

For safe practice, use targets that explicitly allow scanning, such as `scanme.nmap.org`.
