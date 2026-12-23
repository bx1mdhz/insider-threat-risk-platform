# Insider Threat Risk Platform

BIG: insider-threat risk platform — programme governance, joiner/mover/leaver, privileged monitoring, exfiltration detection, HR/legal process and response, with dashboard, history and reports. Flask + SQLite.

**BIG project** — dashboard, history, category scores, prioritised roadmap and reports, on SQLite.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --file my-config.txt --out report.md
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (45)

- [high] No named insider-threat programme owner (governance)
- [high] No insider-threat / acceptable-use policy (governance)
- [high] Monitoring not reviewed by legal/privacy (governance)
- [medium] Insider risk indicators not defined (governance)
- [medium] No anonymous reporting channel (governance)
- [medium] No background checks for sensitive roles (hr)
- [high] Joiner access process not controlled (hr)
- [high] Mover (role change) access not reviewed (hr)
- [critical] Leaver access removal not immediate (hr)
- [high] Contractor offboarding not controlled (hr)
- [medium] Managers not trained on warning signs (hr)
- [medium] Staff awareness training not done (hr)
- [high] Least privilege not enforced (access)
- [high] No separation of duties on critical actions (access)
- [high] Privileged sessions not monitored (access)
- [high] Shared accounts still in use (access)
- [medium] Dormant accounts not reviewed (access)
- [high] Access recertification not done (access)
- [high] Crown-jewel data not inventoried (data)
- [medium] Data classification not applied (data)
- [high] No DLP / exfiltration controls (data)
- [medium] USB/removable media not controlled (data)
- [medium] Personal cloud uploads not monitored (data)
- [medium] Email exfiltration not monitored (data)
- [low] Sensitive printing not monitored (data)
- [medium] No UEBA / behaviour analytics (detection)
- [high] No bulk-download alerts (detection)
- [medium] No after-hours access alerts (detection)
- [medium] VPN/remote logs not correlated (detection)
- [low] Physical access logs not correlated (detection)
- [high] No insider case-management process (response)
- [medium] Not forensically ready for insider cases (response)
- [medium] HR investigation process not defined (response)
- [low] No lawful watchlist/heightened-monitoring process (response)
- [medium] Third-party insider risk not covered (governance)
- [high] Leaver access removal takes over 4 hours (hr)
- [high] Access recertification under 95% (access)
- [medium] Awareness training completion under 95% (hr)
- [high] Privileged sessions recorded under 100% (access)
- [medium] Insider alert triage over 24 hours (detection)
- [medium] Overdue insider cases open (response)
- [medium] Dormant accounts present (access)
- [high] Shared accounts present (count) (access)
- [low] Too many USB exceptions (data)
- [high] Unreviewed bulk-download events (detection)

## License

MIT — see [LICENSE](LICENSE).
