# Okta Application Onboarding Automation

End-to-end automation for onboarding SAML 2.0 and OIDC applications into Okta.

---

## Project structure

```
okta_onboarding/
├── okta_onboarding/
│   ├── __init__.py        # Package metadata
│   ├── __main__.py        # CLI entry point + onboarding orchestration
│   ├── client.py          # Okta REST API client (rate limiting, dry-run)
│   ├── saml.py            # SAML app creation + SP metadata parsing + IdP metadata fetch
│   ├── oidc.py            # OIDC app creation + auth server + scopes/claims + policies
│   ├── assignments.py     # User and group assignment helpers
│   └── reporter.py        # Rich CLI output + HTML report + JSON run log
├── configs/
│   ├── config_saml.json   # Sample SAML config
│   └── config_oidc.json   # Sample OIDC config
├── metadata/              # Place SP metadata XML files here
├── okta_output/           # Auto-created — reports, certs, metadata saved here
├── requirements.txt
├── setup.py
└── .env                   # OKTA_DOMAIN + OKTA_API_TOKEN (never commit this)
```

---

## Setup

```bash
# 1. Clone / create project
cd okta-application-onboarding

# 2. Create virtual environment
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure credentials
cp .env.example .env
# Edit .env and set OKTA_DOMAIN and OKTA_API_TOKEN
```

**.env file:**
```
OKTA_DOMAIN=your-org.okta.com
OKTA_API_TOKEN=your_api_token_here
```

---

## Usage

### SAML onboarding

```bash
# Auto-detect settings from SP metadata file
python -m okta_onboarding --type saml \
       --config configs/config_saml.json \
       --sp-metadata metadata/SPMetadata_Prod.xml

# Auto-detect from live metadata URL
python -m okta_onboarding --type saml \
       --config configs/config_saml.json \
       --sp-metadata https://myapp.com/saml/metadata

# Manual mode (acs_url + sp_entity_id in config)
python -m okta_onboarding --type saml --config configs/config_saml.json
```

### OIDC onboarding

```bash
python -m okta_onboarding --type oidc --config configs/config_oidc.json
```

### Dry run (no API calls)

```bash
python -m okta_onboarding --type saml \
       --config configs/config_saml.json \
       --sp-metadata metadata/SPMetadata_Prod.xml \
       --dry-run
```

### All CLI options

| Flag | Default | Description |
|---|---|---|
| `--type` | required | `saml` or `oidc` |
| `--config` | required | Path to JSON config file |
| `--sp-metadata` | None | (SAML) SP metadata XML file or URL |
| `--dry-run` | False | Preview without API calls |
| `--output-dir` | `./okta_output` | Where to save reports and certs |
| `--log-file` | None | Also write logs to this file |
| `--verbose` / `-v` | False | Enable DEBUG logging |
| `--no-report` | False | Skip HTML report generation |

---

## Output files

Every run saves to `okta_output/` (or your `--output-dir`):

| File | Description |
|---|---|
| `idp_metadata.xml` | Okta IdP metadata — give to SP team |
| `idp_signing.pem` | Okta signing certificate |
| `oidc_summary.json` | OIDC app ID, client ID, auth server ID |
| `report.html` | Branded HTML summary report — shareable |
| `run_log.json` | Machine-readable JSON audit log |

---

## Module responsibilities

| Module | Responsibility |
|---|---|
| `client.py` | All Okta API calls, rate limiting, dry-run interception |
| `saml.py` | SP metadata XML parsing, SAML app creation, IdP metadata download |
| `oidc.py` | OIDC app creation, auth server, scopes, claims, access policies |
| `assignments.py` | User and group assignment, ID resolution by name or login |
| `reporter.py` | Rich terminal output, HTML report, JSON run log |
| `__main__.py` | CLI argument parsing, flow orchestration, error handling |
