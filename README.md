# Provex

[English](README.md) | [한국어](README.ko.md)

Provex is a CLI for Android APK analysis. It examines Content Providers and Activity paths that accept external URIs. It finds access settings, URIs, and input paths in an APK. It then runs prepared checks on a connected device and saves JSON evidence.

## Install

Use Python 3.10 or later. Install Provex from the repository root.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

Downloads need network access. Device checks need Android SDK Platform-Tools, `adb`, and a connected device or emulator.

## Quick start

### Check one app

```bash
provex exploit --package com.example.app --serial emulator-5554
```

Replace the package name and device serial with your values. Provex downloads the APK and installs it on the device. It then runs static analysis and device checks. You can omit `--serial` if you connect one device.

### Check several apps

```bash
provex --source ps --category PHOTOGRAPHY --count 10 --serial emulator-5554
```

This command selects up to 10 apps from the Play Store photography category. The pipeline runs in this order: collect → download → install → static analysis → device checks. Each phase processes the selected apps before the next phase starts. Use `provex app collect --list-categories` to see all categories.

### Analyze an APK without a device

```bash
mkdir -p output
provex scan collect ./my-app.apk -o output/metadata.json
provex scan targets output/metadata.json
```

The first command saves Provider and input data to `metadata.json`. The second command saves device check candidates to `targets.json`.

### View results

```bash
provex view
```

The local web view shows candidates and check results for each app. Use `provex view --root PATH` to read another result directory.

## Commands

| Command | Purpose |
| --- | --- |
| `provex [options]` | Run the full pipeline |
| `provex app` | Collect, download, install, or remove apps |
| `provex scan` | Analyze APKs and create check candidates |
| `provex exploit` | Run prepared checks on a device |
| `provex continue` | Check apps from a reviewed resume list |
| `provex view` | Read saved results |

Use `provex --help` or the `--help` option for a command to see its options. Use `--skip-install --skip-exploit` to download and analyze apps without device checks. Use `provex exploit sqli --help` for SQL injection and database options.

## Checks and results

Static analysis reads the APK manifest, resources, and DEX code. It finds input paths in Content Providers and Activities. Device checks cover SQL injection, file path traversal, unauthorized queries, and URI permission grants. Provex uses sqlmap to check prepared SQL injection inputs.

| File | Contents |
| --- | --- |
| `output/apks/<package>/metadata.json` | App components and static analysis |
| `output/apks/<package>/targets.json` | Device check candidates and their preparation status |
| `output/apks/<package>/exploit-report.json` | Requests, responses, and result evidence |
| `output/pipeline-summary.json` | Result summary for each app |

`confirmed` means a check reproduced the reported effect. `suspected` means the result needs review. `inconclusive` means the current evidence does not support a decision. Static candidates and device check results are separate.

The full pipeline installs apps. Device checks send requests to them. Use an authorized target and a dedicated test device.

## Discord alerts

Save a Discord webhook URL as the only line in `output/webhook.txt`. Provex sends new dynamic `confirmed` and `suspected` results to that channel. Each alert includes the finding type, package name, URI and input vector, available source and sink code locations, and a stable finding ID.

Provex records local sends in `output/discord-alerts.sent`. Team members can compare finding IDs across runs. A webhook alone cannot prevent posts from separate machines. Git ignores `output/webhook.txt` through `.gitignore`. Create the file, add the URL, and keep it out of commits.

## Further reading

- [Results and web view](provex/view/README.md) (Korean)
- [Static analysis and batch runs](provex/cp_analysis/README.md) (Korean)
- [SQL injection checks](provex/exploit/sqli/README.md) (Korean)
- [File path checks](provex/exploit/path_traversal/README.md) (Korean)
- [MCP integration](provex/mcp_server/README.md) (Korean)

## Reported CVEs

- [CVE-2026-155810](https://www.cve.org/CVERecord?id=CVE-2026-155810) · Ghost Commander

## License

This project is licensed under [GPL-3.0-only](LICENSE).

## Contributors

- Seunghyeon Tak [@txxtuser](https://github.com/txxtuser)
- Mingyu Kim [@minnggyuu](https://github.com/minnggyuu)
- Seungjin Ban [@b4nd4l](https://github.com/b4nd4l)
- PM: Woobeen Cho [@shable00](https://github.com/shable00)
- Mentor: Joowon Kim [@arrester](https://github.com/arrester)
