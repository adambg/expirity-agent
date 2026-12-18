# Changelog

The agent follows [Semantic Versioning](https://semver.org). Releases are tagged `vMAJOR.MINOR.PATCH`. While the version is below 1.0.0, a minor version may change the configuration format.

The agent version is separate from the protocol version (`v1`, in the URL), and each report carries the agent version.

## [Unreleased]

### Added

- Apache License 2.0, README and the v1 protocol document.
- Core agent: configuration file, the `run`, `once`, `check-config` and `version` commands, and heartbeat reports over HTTPS with retries and proxy support.
