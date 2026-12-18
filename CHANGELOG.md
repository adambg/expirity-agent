# Changelog

The agent follows [Semantic Versioning](https://semver.org). Releases are tagged `vMAJOR.MINOR.PATCH`. While the version is below 1.0.0, a minor version may change the configuration format.

The agent version is separate from the protocol version (`v1`, in the URL), and each report carries the agent version.

## [Unreleased]

### Added

- Certificates of TLS endpoints: `targets` (with SNI), a private CA bundle (`caBundle`), and a trust verdict for each certificate.
- STARTTLS for SMTP, IMAP, POP3, LDAP and FTP (`starttls`).
- Targets added in Expirity, limited by `serverTargets` in the local configuration.
- Certificate files, PEM or DER (`files`).
- Windows certificate stores (`stores`).
- Windows service (`service install` and `service uninstall`), a systemd unit and a Dockerfile.
- Logging to a file with rotation (`log.file`).
- Optional, rate-limited scanning of address ranges (`scan`), off by default.

## [0.1.0] - 2026-12-18

Early preview: the agent connects and sends heartbeats. It does not check any certificates yet.

### Added

- Apache License 2.0, README and the v1 protocol document.
- Core agent: configuration file, the `run`, `once`, `check-config` and `version` commands, and heartbeat reports over HTTPS with retries and proxy support.
