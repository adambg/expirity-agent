# Agent protocol, v1

The agent talks to one endpoint. Every request is made by the agent; the server never connects to it.

```
POST /api/ingest/v1/report
Authorization: Bearer <agent token>
Content-Type: application/json
```

The same request is the heartbeat (empty `certificates`) and the report. Each agent has its own token, shown once when the agent is registered and revocable at any time.

## Request

```json
{
  "agent": {"version": "1.0.0", "hostname": "host1", "intervalSeconds": 3600},
  "certificates": [
    {
      "source": {"kind": "network", "host": "vpn.corp.example", "port": 443, "sni": ""},
      "certificate": {
        "fingerprint": "64 hex characters: SHA-256 of the DER leaf",
        "notBefore": "2026-01-01T00:00:00Z",
        "notAfter": "2027-01-01T00:00:00Z",
        "issuer": "Corp Issuing CA",
        "issuerOrg": "Corp",
        "sans": ["vpn.corp.example"],
        "keyAlgo": "RSA",
        "keyBits": 2048,
        "trusted": true,
        "trustReason": ""
      }
    },
    {
      "source": {"kind": "file", "location": "/etc/ssl/app.pem"},
      "failed": true,
      "failureReason": "no such file"
    }
  ]
}
```

Unknown fields are rejected.

| Field | Rules |
|---|---|
| `agent.version` | up to 40 bytes |
| `agent.hostname` | up to 253 bytes |
| `agent.intervalSeconds` | 60 to 86400 |
| `source.kind` | `network`, `file`, `store` or `kubernetes` |
| `source.host`, `source.port` | required for `network`; port 1 to 65535 |
| `source.sni` | optional, `network` only |
| `source.starttls` | optional, `network` only: `smtp`, `imap`, `pop3`, `ldap` or `ftp`; absent means TLS from the first byte |
| `source.location` | required for other kinds, up to 512 bytes. It identifies the source between reports: the file path for `file`, and `LocalMachine\My\<subject name>` for `store` |
| `certificate.issuer`, `issuerOrg`, `keyAlgo` | up to 512, 256 and 32 bytes |
| `certificate.sans` | up to 100 entries of 253 bytes |
| `certificate.keyBits` | 0 to 16384 |
| `certificate.trustReason` | when `trusted` is false: `self_signed`, `untrusted_chain`, `hostname_mismatch` or `not_yet_valid` |

An item has either `certificate`, or `failed: true` and a `failureReason` (up to 200 characters are kept). Trust is decided by the agent; the server does not validate the chain again.

One report holds at most 500 certificates and 1 MiB. Larger sets are sent in several requests.

## Response

```json
{
  "ok": true,
  "accepted": 1,
  "rejected": [{"index": 1, "code": "invalid_location"}],
  "warnings": [],
  "monitored": 12,
  "allowance": 1000,
  "config": {"intervalSeconds": 3600, "targets": [{"host": "vpn.corp.example", "port": 443}]},
  "serverTime": "2026-12-18T12:00:00Z"
}
```

A rejected item does not fail the rest of the report. `index` is its position in `certificates`.

| Rejection code | Meaning |
|---|---|
| `invalid_source`, `invalid_host`, `invalid_port`, `invalid_location` | the source is not valid |
| `invalid_fingerprint`, `invalid_dates`, `invalid_certificate` | the certificate data is not valid |
| `duplicate_source` | the same source appears twice in one report |
| `inbox_full` | too many discovered certificates; new ones are not added |
| `try_again`, `internal` | not saved; send it again at the next interval |

Warnings: `inbox_full`, `over_allowance`.

`config` is the server's configuration for this agent. An interval set in the agent's own configuration wins; otherwise the agent uses `intervalSeconds`. It reports the interval it uses, because the server considers an agent offline after three missed intervals. `targets` are network targets (`host`, `port`, optional `sni` and `starttls`) that the agent may add, limited to its local allowlist.

## Errors

```json
{"error": {"code": "unauthorized", "message": "Missing or invalid token."}}
```

| Status | Code | Agent behaviour |
|---|---|---|
| 400 | `bad_request` | do not repeat the same body |
| 401 | `unauthorized` | the token is missing, unknown or revoked |
| 403 | `tier_not_allowed`, `account_suspended` | keep running, retry at the normal interval |
| 405 | `method_not_allowed` | - |
| 413 | `payload_too_large` | split the report |
| 429 | `rate_limited` | wait for `Retry-After` seconds |
| 500 | `internal` | retry later |
