# Eat the Frog

Start a timed focus session from Android and send it to explicitly paired Android and Windows devices. The FastAPI control plane delivers account-scoped policy snapshots. Each agent applies and expires its policy locally, including while offline.

| Directory | What to review |
| --- | --- |
| [backend](backend/focus) | OIDC and device tokens, pairing, session transactions, expiry and delivery status |
| [android](android/app/src/main/java/com/eatthefrog/focus) | Compose controller, Accessibility app guard, split-route DNS VPN and monotonic policy cache |
| [desktop-agent](desktop-agent) | Go Windows service, dual-stack loopback resolver, adapter DNS journal and separate recovery service |
| [protocol](protocol) | Endpoint and policy contract |
| [infra](infra) | PostgreSQL, API and HTTPS reverse proxy |

## Run the backend locally

Use Python 3.12. The development backend uses SQLite by default. Pick a random development token and run the following from the checkout.

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r backend/requirements.txt
export FOCUS_DEV_ACCOUNT_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
alembic -c backend/alembic.ini upgrade head
uvicorn --app-dir backend focus.api:app --host 127.0.0.1 --port 8000
```

The debug APK has **Local development sign-in** for this token. An Android emulator can reach the host at `http://10.0.2.2:8000`. A physical Android device can use `adb reverse tcp:8000 tcp:8000` and `http://127.0.0.1:8000` for debugging. Cross-device use requires the shared HTTPS API below.

## Run a shared HTTPS backend

Point a hostname at a Linux host with Docker and Compose. Copy `infra/.env.example` to `infra/.env` and supply the hostname, a URL-safe random PostgreSQL password, and your OIDC issuer, API audience and JWKS URL. The API validates RS256 access tokens for that issuer and audience. Register a public native OAuth client with authorization code, PKCE, the `openid profile offline_access` scopes, and redirect URI `com.eatthefrog.focus:/oauth2redirect`. Configure the provider to issue access tokens for the Focus API. The controller exposes an optional `audience` request parameter for providers that require it.

```sh
docker compose --env-file infra/.env -f infra/compose.yml up -d --build
```

Caddy provisions TLS when the hostname resolves and ports 80 and 443 are reachable. The API container runs Alembic migrations at startup. Back up the PostgreSQL data volume before upgrades.

## Install and pair

1. Open `android/` in Android Studio or run `gradle :app:assembleDebug` in that directory with Gradle 8.9, JDK 17 and Android SDK 35. Install the debug APK and sign in with the API origin, issuer and public client ID.
2. Tap **Pair this phone**. Use **App guard settings** and **VPN permission** to grant the relevant permissions. Android's existing VPN and private DNS settings can affect DNS filtering.
3. Build the Windows executable from `desktop-agent/` with `go build -o focus-agent.exe .` on 64-bit Windows, or use the Windows Actions artifact. On the phone, tap **Pair Windows device**. Open an elevated PowerShell on the PC, then run `./install.ps1 -ApiOrigin https://focus.example.com` and enter the one-use code when prompted.
4. Select the devices, blocklist and duration. The session screen shows delivery status. Check each device's heartbeat for observed app and network health. Unselected devices keep their normal access.

Run `./uninstall.ps1` from an elevated PowerShell to remove the Windows services and restore journaled DNS settings. See [device verification and recovery](docs/device-validation.md) before testing DNS on a machine you depend on.

## Verify

- Backend tests run with `PYTHONPATH=backend pytest -q` after installing `pytest httpx==0.28.1`. Set `FOCUS_TEST_DATABASE_URL` to a **dedicated** PostgreSQL database to exercise row locking. The fixture drops and recreates its tables.
- Run `go test ./...` in `desktop-agent/` for policy expiry, revision, DNS matching and transport checks.
- Run `gradle :app:testDebugUnitTest :app:assembleDebug` in `android/` for Android policy and packet checks and the sideload APK.

The [device matrix](docs/device-validation.md) lists checks that need physical devices. DNS-only blocking applies to fresh lookups through the system resolver. Cached connections, direct IPs, encrypted DNS and independently configured resolvers can bypass it.
