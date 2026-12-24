<div align="center">

<img src="docs/images/icon.png" width="96" alt="">

# SentinelLite

**A security check-up for your own Windows PC.**

[**Download**](https://github.com/canona/SentinelLite/releases/latest) · [Issues](https://github.com/canona/SentinelLite/issues) · [Tiếng Việt](README.md)

</div>

> [!NOTE]
> The app's interface and documentation are in **Vietnamese**. An English interface does not exist yet; help is welcome.

![Dashboard with a security score, an urgent alert and four summary cards](docs/images/dashboard.png)

<sub>Screenshots use sample data.</sub>

## What it does

- **Scores the PC from 0 to 100** and explains every deduction.
- **Lists what runs in the background:** processes, services, scheduled tasks and startup entries. Each one gets a digital-signature check and a written reason for its risk score.
- **Finds vulnerable software:** compares installed versions of 32 common products against NVD version ranges, and puts CVEs in the CISA KEV catalog first. It only reports a CVE as confirmed when the product's CPE has been verified and the version can be compared.
- **Updates through winget** after you confirm, then re-reads the installed version.
- **Checks 8 Windows settings** (updates, antivirus, firewall, UAC, SMBv1, RDP, BitLocker, Secure Boot), with quick fixes for three of them and undo.
- **Shows open ports and connections**, and exports HTML or JSON reports.

## What it is not

SentinelLite is **not an antivirus or EDR**. It has no kernel driver, does not block anything in real time and does not replace Microsoft Defender. Risk scores tell you what to look at, not what is malware. It scans only the local machine and does not run in the background.

## Install

Requires 64-bit Windows 11 or Windows 10 22H2 and the [.NET 10 Desktop Runtime x64](https://dotnet.microsoft.com/download/dotnet/10.0). Get the installer or the portable ZIP from [Releases](https://github.com/canona/SentinelLite/releases/latest).

The binaries are **not code-signed**, so SmartScreen will warn you. Check them against `SHA256SUMS.txt`, or verify that they were built from this repository:

```powershell
gh attestation verify SentinelLite-1.0.0-win-x64-setup.exe --repo canona/SentinelLite
```

## Privacy

No account and no telemetry. To look up CVEs, the app sends NVD the standard product names (CPE) of installed software that is in its catalog, without versions. Processes, hashes, command lines and scan results stay on the PC.

## For developers

C#, WPF, .NET 10, SQLite. Things that may interest you:

- The app runs unelevated. Privileged actions go through a separate elevated process that treats its request file as untrusted: fixed allowlist, one-time nonce, two-minute expiry, re-verification of the target and its own confirmation dialog.
- `Core` and `Data` contain no Windows APIs, which is enforced by tests that inspect assembly metadata, so that a Linux version is possible later.
- Catalog entries (CPE, winget ID, URL) are checked by a tool, with the [evidence committed](docs/catalog-verification-report.md).

```powershell
dotnet build SentinelLite.slnx
dotnet test --solution SentinelLite.slnx
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Licensed under [MIT](LICENSE).

*This product uses the NVD API but is not endorsed or certified by the NVD.*
