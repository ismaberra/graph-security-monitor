"""
reporter.py — Génération des rapports de sécurité.

=== Pourquoi deux formats de sortie ? ===

Un pipeline SOAR produit deux types de sorties :

1. Rapport humain (rapport_YYYYMMDD.md) :
   Pour l'analyste SOC senior qui reçoit le brief du matin. Il doit
   comprendre en 2 minutes quelles sont les alertes critiques et quoi
   faire. Format lisible, structuré, priorisé.

2. Événements machine (events.jsonl) :
   Pour l'ingestion dans le SIEM (Sentinel, Splunk). Format JSON Lines
   (une ligne = un événement JSON) : c'est le format standard pour
   l'ingestion en streaming. Ces données permettent la corrélation
   à long terme, les dashboards, et l'archivage légal.

=== JSON Lines vs JSON ===

Le format .jsonl (JSON Lines) a une entrée JSON par ligne plutôt qu'un
grand tableau JSON. Avantage : les outils SIEM peuvent ingérer le fichier
en streaming sans le charger entièrement en mémoire — crucial pour des
fichiers de millions d'événements.
"""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from correlator import EnrichedAlert

logger = logging.getLogger(__name__)

OUTPUT_DIR = Path("output")


def generate_report(enriched_alerts: list[EnrichedAlert], output_dir: Path = OUTPUT_DIR) -> dict:
    """
    Point d'entrée principal : génère tous les fichiers de sortie.

    Retourne un dict avec les chemins des fichiers créés et les statistiques
    du rapport (utile pour les tests et pour le résumé CLI).
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    stats = _compute_stats(enriched_alerts)

    # 1. Rapport lisible en Markdown
    md_path = output_dir / f"security_report_{timestamp}.md"
    _write_markdown_report(enriched_alerts, stats, md_path)

    # 2. Événements SIEM-ready en JSON Lines
    jsonl_path = output_dir / "events.jsonl"
    _append_jsonl_events(enriched_alerts, jsonl_path)

    logger.info("Rapport généré : %s", md_path)
    logger.info("Événements JSONL : %s", jsonl_path)

    return {
        "report_path": str(md_path),
        "events_path": str(jsonl_path),
        "stats": stats,
        "timestamp": timestamp,
    }


def _compute_stats(alerts: list[EnrichedAlert]) -> dict:
    """Calcule les statistiques globales pour le résumé du rapport."""
    levels = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for a in alerts:
        levels[a.risk_level] = levels.get(a.risk_level, 0) + 1

    return {
        "total": len(alerts),
        "critical": levels["CRITICAL"],
        "high": levels["HIGH"],
        "medium": levels["MEDIUM"],
        "low": levels["LOW"],
        "with_user_context": sum(1 for a in alerts if a.user_display_name),
        "accounts_disabled": sum(1 for a in alerts if a.account_enabled is False),
    }


def _write_markdown_report(
    alerts: list[EnrichedAlert], stats: dict, path: Path
) -> None:
    """
    Génère le rapport Markdown pour les analystes SOC.

    Structure : résumé exécutif → alertes critiques → alertes high → etc.
    Les analystes reçoivent ce rapport au shift morning pour prioriser leur journée.
    """
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"# Security Alert Report — {now}",
        "",
        "## Executive Summary",
        "",
        f"| Niveau | Nombre |",
        f"|--------|--------|",
        f"| 🔴 CRITICAL | {stats['critical']} |",
        f"| 🟠 HIGH | {stats['high']} |",
        f"| 🟡 MEDIUM | {stats['medium']} |",
        f"| 🟢 LOW | {stats['low']} |",
        f"| **Total** | **{stats['total']}** |",
        "",
        f"> Alertes avec contexte utilisateur résolu : **{stats['with_user_context']}/{stats['total']}**  ",
        f"> Comptes désactivés avec alerte active : **{stats['accounts_disabled']}**",
        "",
        "---",
        "",
        "## Alertes par priorité",
        "",
    ]

    if not alerts:
        lines += [
            "*Aucune alerte récupérée. Si les credentials Azure sont configurés,*",
            "*vérifiez les permissions API et que le tenant contient des données de sécurité.*",
            "",
            "*En mode démo, lancez : `python main.py --demo`*",
        ]
    else:
        for alert in alerts:
            lines += _format_alert_section(alert)

    path.write_text("\n".join(lines), encoding="utf-8")


def _format_alert_section(alert: EnrichedAlert) -> list[str]:
    """Formate une alerte enrichie en section Markdown."""
    level_emoji = {
        "CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"
    }.get(alert.risk_level, "⚪")

    lines = [
        f"### {level_emoji} [{alert.risk_level}] {alert.title}",
        "",
        f"**Score de risque :** {alert.risk_score}  ",
        f"**Sévérité source :** {alert.severity}  ",
        f"**Catégorie :** {alert.category}  ",
        f"**Créée le :** {alert.created_at}  ",
        f"**ID :** `{alert.alert_id}`",
        "",
    ]

    if alert.description:
        lines += [f"**Description :** {alert.description}", ""]

    # Contexte utilisateur
    if alert.user_display_name or alert.user_id:
        lines.append("**👤 Utilisateur ciblé**")
        lines.append("")
        if alert.user_display_name:
            lines.append(f"- Nom : {alert.user_display_name}")
        if alert.user_principal_name:
            lines.append(f"- UPN : {alert.user_principal_name}")
        if alert.user_department:
            lines.append(f"- Département : {alert.user_department}")
        if alert.user_job_title:
            lines.append(f"- Rôle : {alert.user_job_title}")
        if alert.account_enabled is not None:
            status = "✅ Actif" if alert.account_enabled else "🚫 **DÉSACTIVÉ**"
            lines.append(f"- Compte : {status}")
        lines.append("")

    # Comportement de connexion
    if alert.total_signins > 0 or alert.enrichment_errors:
        lines.append("**🔐 Comportement de connexion (7 derniers jours)**")
        lines.append("")
        lines.append(f"- Connexions analysées : {alert.total_signins}")
        lines.append(f"- Connexions échouées : {alert.recent_failed_signins}")
        if alert.suspicious_countries:
            lines.append(f"- ⚠️ Pays suspects : {', '.join(alert.suspicious_countries)}")
        if alert.signin_ips:
            ips_display = ", ".join(alert.signin_ips[:5])
            if len(alert.signin_ips) > 5:
                ips_display += f" (+{len(alert.signin_ips) - 5} autres)"
            lines.append(f"- IPs observées : {ips_display}")
        lines.append("")

    # Erreurs d'enrichissement
    if alert.enrichment_errors:
        lines.append("**⚠️ Limitations d'enrichissement**")
        lines.append("")
        for err in alert.enrichment_errors:
            lines.append(f"- {err}")
        lines.append("")

    lines += ["---", ""]
    return lines


def _append_jsonl_events(alerts: list[EnrichedAlert], path: Path) -> None:
    """
    Écrit les événements en format JSON Lines pour ingestion SIEM.

    Append (pas overwrite) : si le script tourne plusieurs fois par jour,
    tous les événements sont conservés dans le même fichier chronologique.
    Le SIEM dépilera ces nouvelles lignes à chaque run.
    """
    timestamp = datetime.now(timezone.utc).isoformat()

    with path.open("a", encoding="utf-8") as f:
        for alert in alerts:
            event = {
                "timestamp": timestamp,
                "source": "graph-security-monitor",
                "alert_id": alert.alert_id,
                "title": alert.title,
                "severity": alert.severity,
                "category": alert.category,
                "risk_score": alert.risk_score,
                "risk_level": alert.risk_level,
                "status": alert.status,
                "created_at": alert.created_at,
                "user": {
                    "id": alert.user_id,
                    "display_name": alert.user_display_name,
                    "upn": alert.user_principal_name,
                    "department": alert.user_department,
                    "account_enabled": alert.account_enabled,
                },
                "behavior": {
                    "total_signins": alert.total_signins,
                    "failed_signins": alert.recent_failed_signins,
                    "suspicious_countries": alert.suspicious_countries,
                    "unique_ips_count": len(alert.signin_ips),
                },
                "enrichment_complete": alert.enrichment_complete,
                "enrichment_errors": alert.enrichment_errors,
            }
            f.write(json.dumps(event, ensure_ascii=False) + "\n")
