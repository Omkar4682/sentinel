# Sentinel

**A lightweight Linux threat detector.** Sentinel tails the system authentication log in real time, turns raw log lines into structured security events, detects brute-force-style behaviour with sliding-window rules, stores everything in PostgreSQL, and shows it on a web dashboard.

## Features

- **Live log monitoring**: follows `/var/log/auth.log` like `tail -f` and processes each new line as it appears.
- **Log parsing**: classifies lines into event types such as failed logins, failed `su` attempts, `sudo` commands, and session open/close.
- **Rule-based detection**: a per-user sliding time window raises an alert when failures cross a threshold, with de-duplication so one burst produces one alert.
- **Persistent storage**: every recognized event and every alert is saved to PostgreSQL.
- **REST API**: an Express server exposes alerts, stats and events, with filters by user and severity.
- **Dashboard**: a React UI with summary cards, an alerts table (filter by severity and user) and an events page.
- **Runs as a service**: includes an example `systemd` unit file.

## Architecture

```
/var/log/auth.log
      │
      ▼
 monitor.py ──► parser.py ──► detector.py ──► database.py ──► PostgreSQL
 (tail new      (structured    (sliding-window  (events +        │
  lines)         events)        rules → alerts)  alerts tables)  │
                                                                 ▼
                                              Express API (server/, port 3000)
                                                                 │
                                                                 ▼
                                              React dashboard (client/, port 5173)
```

## Detection rules

Rules live in `src/detector.py` in the `RULES` list.


| Event type | Threshold | Window | Severity | Alert type |
|---|---|---|---|---|
| `authentication_failure` | 3 failures | 5 min | high | `repeated_authentication_failure` |
| `failed_privilege_switch` | 3 failures | 5 min | very high | `repeated_privilege_switch_failure` |

To add a rule, add a dictionary with `event_type`, `threshold`, `window_minutes`, `severity` and `alert_type`. The analyzer picks it up automatically.

### Recognized event types

`authentication_failure`, `password_check_failed`, `failed_privilege_switch`, `privilege_switch`, `privileged_session_opened`, `sudo_command`, `session_opened`, `session_closed`. Anything else is labelled `unknown` and not stored.

## Project structure

```
sentinel/
├── analyzer/            # Entry point: python -m analyzer.main
│   └── main.py
├── src/                 # Core detection logic
│   ├── monitor.py       #   tails the log file
│   ├── parser.py        #   log line -> event
│   ├── detector.py      #   sliding-window detection rules
│   └── database.py      #   PostgreSQL persistence
├── server/              # Node.js + Express REST API
│   ├── routes/
│   ├── controllers/
│   └── helpers/         #   SQL queries and DB pool
├── client/              # React + Vite dashboard
│   └── src/{pages,layouts,services}
├── systemd/             # Example service file
└── test_logs/           # Sample auth.log for testing
```

## Tech stack

Python 3.10+ (`psycopg`, `python-dotenv`) · Node.js + Express 5 · PostgreSQL · React 19 + Vite + React Router

## Getting started

### Prerequisites

- Python 3.10 or newer (the code uses `match` statements)
- Node.js 20 or newer
- PostgreSQL
- A Linux system that writes `auth.log` with **ISO-8601 timestamps**, as in `test_logs/auth.log`. The traditional `Oct 20 10:00:01` syslog format is not supported by the parser.

### 1. Clone

```bash
git clone https://github.com/Omkar4682/sentinel.git
cd sentinel
```

### 2. Set up PostgreSQL

```sql
CREATE USER sentinel_app WITH PASSWORD 'your_password';
CREATE DATABASE sentinel OWNER sentinel_app;
```

Then connect as that user (`psql -h localhost -U sentinel_app -d sentinel`) and create the tables:

```sql
CREATE TABLE events (
    id         SERIAL PRIMARY KEY,
    timestamp  TIMESTAMPTZ,
    username   TEXT,
    event_type TEXT,
    service    TEXT,
    host       TEXT,
    message    TEXT
);

CREATE TABLE alerts (
    id             SERIAL PRIMARY KEY,
    first_event    TIMESTAMP,
    username       TEXT,
    alert_type     TEXT,
    severity       TEXT,
    time_window    TEXT,
    total_attempts INT,
    records        JSONB
);
```

### 3. Configure the environment

Create a `.env` file in the repository root:

```
SENTINEL_DB_PASSWORD=your_password
```

Both the Python analyzer and the Node server read the database password from this file.

### 4. Run the analyzer

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install "psycopg[binary]" python-dotenv

# Test mode (reads test_logs/auth.log)
python3 -m analyzer.main --test

# Real mode (reads /var/log/auth.log; your user needs read access, e.g. the `adm` group)
python3 -m analyzer.main
```

Run it from the repository root.

> **Note:** like `tail -f`, the analyzer starts at the **end** of the file and only processes lines added after it starts. To see alerts in test mode, start the analyzer, then in another terminal append sample lines:
>
> ```bash
> cp test_logs/auth.log /tmp/sample.log
> cat /tmp/sample.log >> test_logs/auth.log
> ```
>
> Restore the sample file afterwards with `git checkout test_logs/auth.log`.

### 5. Run the API server

```bash
cd server
npm install
npm run dev        # http://localhost:3000
```

### 6. Run the dashboard

```bash
cd client
npm install
npm run dev        # http://localhost:5173
```

### Run as a background service (optional)

Copy `systemd/sentinel.service.example` to `/etc/systemd/system/sentinel.service`, replace `YOUR_USERNAME` and `PATH_TO_SENTINEL`, then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel
```

## API reference

Base URL: `http://localhost:3000`

| Method | Endpoint | Description |
|---|---|---|
| GET | `/alerts` | All alerts, newest first |
| GET | `/alerts/stats` | Total, high and critical counts plus the 5 most recent alerts |
| GET | `/alerts/users` | Distinct usernames that have alerts |
| GET | `/alerts/user/:username` | Alerts for one user |
| GET | `/alerts/severity/:severity` | Alerts of one severity |
| GET | `/alerts/filter?severity=&username=` | Alerts matching both filters |
| GET | `/events` | All events, newest first |
| GET | `/events/user/:username` | Events for one user |
| GET | `/events/type/:type` | Events of one type |

## Known limitations and roadmap

- [ ] The dashboard loads data once; add polling or WebSockets for true live updates
- [ ] Handle malformed or blank log lines in the parser without stopping the analyzer
- [ ] Use a database connection pool instead of opening a connection per event
- [ ] Add `requirements.txt` and a `schema.sql` migration file
- [ ] Support the traditional syslog timestamp format
- [ ] Add more detection rules (for example SSH brute force from a single IP)
- [ ] Add authentication to the API and restrict CORS
- [ ] Build out the Analytics and Detection Rules pages shown in the sidebar

## Authors

Built by [@rohitdhok](https://github.com/rohitdhok) and [@Omkar4682](https://github.com/Omkar4682).

## License

Released under the [MIT License](LICENSE).
