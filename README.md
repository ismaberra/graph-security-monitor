# Graph Security Monitor

A SOAR-style automation pipeline built on Microsoft Graph Security API. Fetches security alerts from Microsoft Defender/Sentinel, enriches them with user context from Entra ID, scores them using a composite risk model, and generates structured reports for SOC analysts.

## What this is

Modern SOC analysts spend 60–70% of their time on manual, repetitive tasks: copying an alert's user ID into Azure AD to check if the account is active, pulling sign-in logs to look for suspicious countries, calculating how many failed logins happened in the past hour. For every alert. Hundreds of times a day.

This pipeline automates those steps. It implements the **Ingest → Enrich → Score → Report** pattern that is at the core of every production SOAR platform (Palo Alto XSOAR, Splunk SOAR, Microsoft Sentinel Logic Apps).

```
Microsoft Graph API
├── /security/alerts_v2    → raw security alerts (Defender, Sentinel, Entra ID)
├── /users/{id}            → user profile (department, role, account status)
└── /auditLogs/signIns     → recent sign-in history (IPs, countries, failures)
         │
         ▼
   Enrichment & Scoring
   ├── Severity weight (high: 40, medium: 20, low: 10)
   ├── Failed sign-ins (×5, capped at 30)
   ├── Suspicious countries (×10 per country outside CH/FR/DE/AT/IT/LU)
   └── Disabled account (+20)
         │
         ▼
   Output
   ├── security_report_YYYYMMDD.md   → human-readable report for analysts
   └── events.jsonl                  → SIEM-ready JSON Lines for ingestion
```

## Quick start

### Option 1: Demo mode (no Azure credentials required)

```bash
git clone <repo-url>
cd graph-security-monitor
pip install -r requirements.txt
python main.py --demo
```

This runs the full pipeline with simulated alerts covering four realistic attack scenarios:
- Brute force → successful sign-in from Russia (CRITICAL)
- Impossible travel: Lausanne → Lagos in 1 hour (HIGH)
- Malware detected on endpoint (HIGH)
- Sign-in from unfamiliar location (LOW)

### Option 2: Live mode with Azure credentials

#### 1. Create an Azure App Registration

In [Azure Portal](https://portal.azure.com):
→ **Azure Active Directory → App registrations → New registration**
- Name: `graph-security-monitor`
- Supported account types: *Accounts in this organizational directory only*
- No redirect URI needed

Copy `tenant_id` and `client_id` from the Overview page.

#### 2. Create a client secret

In your app: **Certificates & secrets → New client secret**
Copy the value immediately (it's only shown once).

#### 3. Grant API permissions

**API permissions → Add permission → Microsoft Graph → Application permissions**

Add:
- `SecurityAlert.Read.All` — to read Defender/Sentinel alerts
- `AuditLog.Read.All` — to read sign-in logs
- `User.Read.All` — to read user profiles from Entra ID

Click **Grant admin consent**.

#### 4. Configure credentials

```bash
cp .env.example .env
# Edit .env with your tenant_id, client_id, client_secret
```

#### 5. Run

```bash
python main.py
python main.py --severity high      # filter by severity
python main.py --verbose            # detailed logs
```

> **Note:** With a free personal Azure account, `/security/alerts_v2` returns an empty list. There are no real Defender alerts in a personal tenant. This is expected — the pipeline handles it gracefully and demonstrates the full flow.

## Project structure

```
graph-security-monitor/
├── auth.py           # OAuth2 Client Credentials flow — machine-to-machine auth
├── graph_client.py   # Microsoft Graph API calls with pagination & error handling
├── correlator.py     # Alert enrichment + composite risk scoring
├── reporter.py       # Markdown report + SIEM-ready JSON Lines output
├── main.py           # CLI entry point
├── config.py         # Centralized configuration (thresholds, scoring weights)
├── demo_data.py      # Simulated alerts and MockGraphClient for demo/tests
├── tests/
│   ├── test_auth.py          # OAuth2 flow, token caching, error cases
│   ├── test_graph_client.py  # API calls, pagination, 403/429 handling
│   ├── test_correlator.py    # Enrichment logic, scoring, edge cases
│   ├── test_reporter.py      # Report generation, JSONL format
│   └── test_integration.py   # Full pipeline with demo data
├── requirements.txt
├── .env.example
└── .gitignore
```

## Running the tests

```bash
pip install -r requirements.txt
pytest tests/ -v
```

Expected output: **~40 tests**, all passing, no network calls (all external APIs are mocked).

The tests cover:
- OAuth2 token caching and automatic refresh
- Rate limit retry (HTTP 429 with `Retry-After` header)
- Pagination via `@odata.nextLink`
- Composite risk scoring for each attack scenario
- Resilience when enrichment partially fails
- JSONL output format compatibility

## Authentication: how OAuth2 Client Credentials works

Unlike user-facing OAuth flows (where a human clicks "Allow"), the **Client Credentials** flow is designed for machine-to-machine automation:

```
Script → Azure AD: POST /oauth2/v2.0/token
                   { client_id, client_secret, grant_type: "client_credentials" }

Azure AD → Script: { access_token, expires_in: 3600 }

Script → Graph API: GET /security/alerts_v2
                    Authorization: Bearer <access_token>
```

The token is cached in memory and automatically refreshed 60 seconds before expiry. This is the standard authentication pattern for all enterprise automation: CI/CD pipelines, Kubernetes workloads, SOAR playbooks.

## Risk scoring model

| Signal | Weight |
|--------|--------|
| Severity: high | +40 |
| Severity: medium | +20 |
| Severity: low | +10 |
| Each failed sign-in (last 7 days) | +5 (max 30) |
| Each sign-in from suspicious country | +10 |
| Account disabled at time of alert | +20 |

| Score | Risk level |
|-------|-----------|
| ≥ 60 | 🔴 CRITICAL |
| ≥ 40 | 🟠 HIGH |
| ≥ 20 | 🟡 MEDIUM |
| < 20 | 🟢 LOW |

Thresholds and weights are configured in `config.py` and can be tuned per organization. A bank would typically lower the thresholds (more sensitive), a startup would raise them (less noise).

## What this would look like in production

| This demo | Production equivalent |
|-----------|----------------------|
| `print("BLOCK: ...")` | API call to Palo Alto firewall or CrowdStrike Falcon |
| `events.jsonl` | Streamed directly into Sentinel / Splunk for ingestion |
| `.env` file | Azure Key Vault or HashiCorp Vault |
| Single script | Playbook in Palo Alto XSOAR or Splunk SOAR |
| Manual trigger | Triggered automatically by SIEM alert webhook |

## License

MIT
