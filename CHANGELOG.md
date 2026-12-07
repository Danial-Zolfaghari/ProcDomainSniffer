# Changelog

## [Unreleased]

### Added
- Unit tests for domain normalization and public-IP filtering.
- CI test execution and artifact verification.
- Community contribution files.
- Windows application manifest requesting administrator elevation at startup (2026-12-07).

### Changed
- Simplified interactive Wireshark dependency installation using the official x64 winget package.
- Collect installer stdout and stderr concurrently and check the exit code before revalidating TShark, Npcap and capture interfaces.
- Report installation results through existing application dialogs and activity logs; offer the official Wireshark download page if automatic setup fails.

### Removed
- Obsolete dedicated installation console window and its XAML/code-behind (2026-12-07).

## [0.1.0] - 2026-10-06

- Initial public Windows release with process-aware network telemetry and GUI tooling.

[Unreleased]: https://github.com/Danial-Zolfaghari/ProcDomainSniffer/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Danial-Zolfaghari/ProcDomainSniffer/releases/tag/v0.1.0
