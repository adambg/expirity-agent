# Expirity Agent

**Open-source agent that monitors the certificates inside your network and reports them to [Expirity](https://expirity.io).**

![Status](https://img.shields.io/badge/status-in%20development-orange) ![License](https://img.shields.io/badge/license-Apache%202.0-blue) [![Version](https://img.shields.io/github/v/tag/adambg/expirity-agent?label=version&sort=semver)](https://github.com/adambg/expirity-agent/releases)

> **Status: in development.** Early development: the agent checks TLS endpoints, certificate files and Windows stores, but there are no packaged builds yet. The list below says what works and what is planned. Reporting into Expirity will need an Expirity plan that includes internal certificate monitoring, which is not on sale yet.

## The problem

Cloud monitoring checks a certificate the way a browser does: from the public internet, against a public hostname. It cannot reach:

- internal web apps, intranets and admin panels
- LDAPS on Active Directory domain controllers
- certificates from an internal certificate authority, such as AD CS, on `.local` and other private names
- services behind a VPN or in a segmented network

An expired certificate in any of these places tends to be noticed only when something stops working.

## What the agent does

It runs on a machine inside your network, reads the certificates you point it at, and sends what it finds to Expirity over HTTPS. Alerts, history and the dashboard are in Expirity; the agent only collects and reports.

```
Your network                               Expirity
+----------------------+                  +--------------------+
|  Expirity Agent      |  outbound HTTPS  |  Ingest API        |
|  services and files  | ---------------> |  alerts, history   |
+----------------------+                  +--------------------+
```

### Works today

- TLS endpoints given as `host:port`, with SNI
- STARTTLS: SMTP, IMAP, POP3, LDAP and FTP
- A custom CA bundle, so certificates from your private CA count as trusted
- Network targets added in Expirity, within limits you set locally
- Certificate files on disk (PEM or DER)
- Windows certificate stores

To try it from source (Go 1.22 or later): copy `config.example.yaml` to `expirity-agent.yaml`, add your targets and token, then run `go run . once`.

### Planned

- Optional scanning of address and port ranges, off by default
- Windows service, systemd unit and Docker image

## Files and certificate stores

- A certificate is trusted if it chains to the system's trusted roots or your `caBundle`. There is no host name to check. If a file holds a server certificate without its intermediates, add them to `caBundle`, or it may be reported as untrusted.
- In a Windows store, certificates are identified by subject name, so that a renewal continues the same entry. Of several with one name, the most recently issued is reported.
- Password-protected containers (PFX, P12, JKS) are not read. Export the public certificate to a `.cer` or `.pem` file.

## What it sends, and what it never does

- **Sends:** details of public certificates (fingerprint, validity dates, issuer, subject alternative names, key type and size), whether the agent trusts each one, where it was found (host and port, or file path or store), and the agent's version and host name.
- **Never sends private keys.** From a file it decodes only the certificate blocks, even when a key sits beside them; from a Windows store it reads only the public certificate. It never parses or exports a key.
- **Never listens.** It only makes outbound connections: to Expirity, and to the targets you configure.
- **You decide what it can reach.** Files, certificate stores and scan ranges are set only in the local configuration file. Expirity can add network targets only within an allowlist that you set locally.

The exact data format is in [docs/protocol.md](docs/protocol.md).

## Why open source

Software that runs inside your network and talks to an outside service should be readable. All of the agent's code is published here.

## What it is not

It is a monitoring agent, not a certificate lifecycle management platform. It does not issue or renew certificates or enforce policy.

## Links

- [expirity.io](https://expirity.io)
- [Documentation](https://expirity.io/docs/)

## Versions

The agent uses [semantic versioning](https://semver.org). Every version is published under [Releases](https://github.com/adambg/expirity-agent/releases) with its notes, and listed in [CHANGELOG.md](CHANGELOG.md).

- **Which version do you run?** `expirity-agent version`
- **Hear about new ones:** on GitHub, choose Watch, then Custom, then Releases.
- **When to upgrade:** release notes say when an upgrade is required or fixes a security problem. Otherwise it is optional.

## License

[Apache License 2.0](LICENSE)
