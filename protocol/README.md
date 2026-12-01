# Agent protocol

The FastAPI service publishes OpenAPI at `/openapi.json`. Account requests use an OIDC access token. Agents use a separate opaque bearer token and can only access their own policy, ACK and heartbeat endpoints.

| Method | Endpoint | Credential |
| --- | --- | --- |
| POST | `/v1/devices/pairing` | Account |
| POST | `/v1/devices/enroll` | One-use pairing code in JSON |
| GET | `/v1/devices` | Account |
| DELETE | `/v1/devices/{id}` | Account |
| POST | `/v1/sessions` | Account plus an `Idempotency-Key` header |
| GET | `/v1/sessions/current` | Account |
| POST | `/v1/sessions/{id}/end` | Account |
| GET | `/v1/devices/me/policy` | Agent |
| POST | `/v1/devices/me/ack` | Agent |
| POST | `/v1/devices/me/heartbeat` | Agent |

A start takes `device_ids`, `duration_seconds` (60–14,400), and `rules`. Rule matching uses `domain_and_subdomains` for `domain` rules and `exact` for `android_package` rules. Every selected device must have an applicable rule. `/v1/sessions/current` returns the active session, the latest ended session with its cancellation delivery status, or JSON null.

An active policy is a full per-device snapshot.

```json
{
  "schema_version": 1,
  "device_id": "b7f746b3-35f3-47c7-991f-381d7d40792d",
  "policy_version": 14,
  "session_id": "6ec6a9e5-4797-46c4-8f3a-8570e25c23cb",
  "state": "ACTIVE",
  "issued_at": "2026-11-30T20:00:00+00:00",
  "server_time": "2026-11-30T20:30:00+00:00",
  "expires_at": "2026-11-30T22:00:00+00:00",
  "ttl_seconds": 5400,
  "rules": [
    {"type": "domain", "value": "youtube.com", "matching_mode": "domain_and_subdomains"}
  ]
}
```

Versions increase separately for each device, including when ending a session. `INACTIVE` and `ENDED` have zero TTL and empty rules. Agents validate the schema and device ID, reject older versions, and clamp equal-version retries to the previous deadline. The budget starts at the monotonic request start and includes a one-second safety margin for timestamp rounding. If a device restarts on a new boot, it keeps the version floor and waits for an authenticated fetch before enforcing again.

ACK describes the result of applying a desired version. Heartbeats use `active_version`, `app`, `network` and `observed_at` (Unix seconds). The backend determines freshness from its own receipt time. Android reports app access separately from system DNS probes. Neither agent collects query names or app usage history.
