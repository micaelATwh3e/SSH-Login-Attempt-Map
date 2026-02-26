# SSH Login Attempt Map

Flask app that reads SSH-related events from `journalctl`, extracts source IPs, geolocates them, and shows them on an interactive map.

## Requirements

- Python 3.10+
- `journalctl` available on the host (systemd journal)
- Read access to journal logs
- Password auth configured (required for internet exposure)

## Security configuration

Create a `.env` file in the project root before running:

```dotenv
APP_USERNAME=admin
APP_PASSWORD=change-this-to-a-strong-password
APP_SECRET_KEY=a-long-random-secret
APP_SESSION_SECURE=0
```

Notes:

- `.env` is loaded automatically at startup.
- Set `APP_SESSION_SECURE=1` when serving over HTTPS.
- You can use `APP_PASSWORD_HASH` instead of `APP_PASSWORD` (Werkzeug hash format).
- If no password is configured, the app returns a configuration error for login.

Optional: you can still use shell exports instead:

```bash
export APP_USERNAME=admin
export APP_PASSWORD='change-this-to-a-strong-password'
export APP_SECRET_KEY='a-long-random-secret'
export APP_SESSION_SECURE=1
```

### Journal access (important)

This app **needs `journalctl` to work**. It runs:

```bash
journalctl -q --no-pager --output=short-iso SYSLOG_FACILITY=10 SYSLOG_FACILITY=4
```

If your user cannot read journals, use one of:

```bash
sudo usermod -aG systemd-journal $USER
```

Then log out/in (or reboot), or run the app with elevated permissions.

## Install

```bash
python3 -m pip install -r requirements.txt
```

## Run

```bash
python3 app.py
```

Optional runtime flags:

```bash
APP_DEBUG=1 APP_USE_RELOADER=0 APP_THREADED=0 APP_PORT=12100 APP_WATCH_INTERVAL_SECONDS=3600 APP_UI_REFRESH_MS=3600000 python3 app.py
```

Defaults are conservative (`APP_DEBUG=0`, `APP_USE_RELOADER=0`, `APP_THREADED=0`, `APP_WATCH_INTERVAL_SECONDS=3600`, `APP_UI_REFRESH_MS=3600000`) to reduce open file descriptor pressure.

Open:

- http://127.0.0.1:12100

## How it works

- First run: reads full matching journal history.
- Next runs: uses `--since` based on saved ingest state (incremental updates).
- Stores cached results in `history.db` for fast map rendering.
- Tracks SSH auth outcome per IP (`accepted` / `refused`) and supports filtering by:
	- auth result
	- day range (slider)

## Data notes

- `first_seen` / `last_seen` come from journal event timestamps.
- Non-routable IPs are marked unresolved.
- Geolocation uses multiple providers with retry/backoff.

## Troubleshooting

### Map shows no data

1) Confirm journals contain matching events:

```bash
journalctl -q --no-pager --output=short-iso SYSLOG_FACILITY=10 SYSLOG_FACILITY=4 | tail -n 20
```

2) Confirm your user can read journal logs:

```bash
journalctl -n 5
```

If permission is denied, add your user to `systemd-journal` and re-login.

3) Confirm the app can call geolocation providers (network access required).

4) If needed, restart clean:

```bash
rm -f history.db
python3 app.py
```

### Data appears but slowly

- The app geolocates with retry/backoff to avoid provider rate limits.
- New data may appear progressively on the map.

### OSError: Too many open files

1) Check your current per-process file descriptor limit:

```bash
ulimit -n
```

2) Raise it for the current shell session before starting the app:

```bash
ulimit -n 8192
python3 app.py
```

3) Ensure you are not running multiple copies of the app at once.
