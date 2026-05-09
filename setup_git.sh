#!/bin/bash
# Initialise le repo git et fait le premier commit.
# À exécuter une seule fois depuis le dossier graph-security-monitor/ :
#   bash setup_git.sh

set -e

echo "Initialisation du repo git..."
git init
git config user.email "ismaberra@gmail.com"
git config user.name "Ismael"
git add -A
git commit -m "feat: initial implementation of graph-security-monitor

SOAR-style pipeline for Microsoft Graph Security API:
- OAuth2 Client Credentials authentication with token caching
- Alert enrichment via /users and /auditLogs/signIns endpoints
- Composite risk scoring (severity + behavioral signals)
- Markdown report + SIEM-ready JSON Lines output
- Demo mode with 4 realistic attack scenarios (no credentials needed)
- 68 unit and integration tests, 100% passing, no network calls"

echo ""
echo "Done! Pour pousser sur GitHub :"
echo "  git remote add origin https://github.com/TON_USER/graph-security-monitor.git"
echo "  git branch -M main"
echo "  git push -u origin main"
