"""
correlator.py — Enrichissement et scoring des alertes de sécurité.

=== Qu'est-ce que l'enrichissement (enrichment) ? ===

Une alerte brute du SIEM ressemble à ça :
    {"id": "abc123", "title": "Suspicious sign-in", "severity": "medium",
     "userStates": [{"aadUserId": "user-xyz"}]}

C'est peu actionnable. L'analyste L1 doit encore aller chercher :
- Qui est user-xyz ? (département, rôle, niveau de criticité)
- Est-ce que son compte est encore actif ?
- D'où se connecte-t-il habituellement ?
- A-t-il eu d'autres connexions suspectes récemment ?

L'enrichissement consiste à automatiser ces lookups et à produire une alerte
enrichie avec tout ce contexte déjà assemblé.

=== Le scoring composite ===

Plutôt que de laisser l'analyste décider manuellement, on calcule un score
numérique qui combine plusieurs signaux :
- Sévérité de l'alerte (signal primaire)
- Nombre de connexions échouées récentes (signal comportemental)
- Connexions depuis des pays inhabituels (signal géographique)
- Statut du compte (signal d'état)

Ce score permet de trier automatiquement les alertes par priorité et
d'appliquer des règles d'escalade cohérentes (pas de décision subjective).
"""

import logging
from dataclasses import dataclass, field
from typing import Optional

from graph_client import GraphSecurityClient
from config import scoring_config

logger = logging.getLogger(__name__)


@dataclass
class EnrichedAlert:
    """
    Alerte de sécurité enrichie avec contexte utilisateur et score de risque.

    Cette structure est ce qu'un analyste SOC L1 reçoit dans son interface,
    après enrichissement automatique. Il peut décider en 30 secondes ce qui
    lui aurait pris 20 minutes manuellement.
    """

    # Champs de l'alerte source (depuis Graph)
    alert_id: str
    title: str
    severity: str
    category: str
    created_at: str
    description: str = ""
    status: str = "new"

    # Enrichissement utilisateur (depuis /users/{id})
    user_id: Optional[str] = None
    user_display_name: Optional[str] = None
    user_principal_name: Optional[str] = None
    user_department: Optional[str] = None
    user_job_title: Optional[str] = None
    account_enabled: Optional[bool] = None

    # Enrichissement comportemental (depuis /auditLogs/signIns)
    total_signins: int = 0
    recent_failed_signins: int = 0
    suspicious_countries: list = field(default_factory=list)
    signin_ips: list = field(default_factory=list)

    # Score de risque composite
    risk_score: int = 0
    risk_level: str = "LOW"

    # Indicateurs d'enrichissement
    enrichment_complete: bool = False
    enrichment_errors: list = field(default_factory=list)


def correlate_alert(alert: dict, client: GraphSecurityClient) -> EnrichedAlert:
    """
    Pipeline d'enrichissement pour une alerte individuelle.

    Étapes :
    1. Extraire les champs de base de l'alerte brute
    2. Identifier l'utilisateur impliqué (s'il y en a un)
    3. Enrichir avec le profil utilisateur depuis Entra ID
    4. Analyser ses logs de connexion récents
    5. Calculer le score de risque composite

    Gestion des erreurs : si l'enrichissement d'une source échoue
    (ex: 403 sur les logs), on continue avec les données disponibles
    plutôt que de faire échouer toute l'alerte. Les erreurs sont logguées
    dans enriched.enrichment_errors pour audit.
    """
    # 1. Champs de base
    enriched = EnrichedAlert(
        alert_id=alert.get("id", ""),
        title=alert.get("title", ""),
        severity=alert.get("severity", "informational"),
        category=alert.get("category", "Unknown"),
        created_at=alert.get("createdDateTime", ""),
        description=alert.get("description", ""),
        status=alert.get("status", "new"),
    )

    # 2. Identifier l'utilisateur ciblé
    user_id = _extract_user_id(alert)
    if not user_id:
        logger.debug("Alerte %s sans utilisateur identifié, skip enrichissement.", enriched.alert_id)
        enriched.risk_score = _compute_base_score(enriched)
        enriched.risk_level = _score_to_level(enriched.risk_score)
        enriched.enrichment_complete = True
        return enriched

    enriched.user_id = user_id

    # 3. Enrichissement profil utilisateur
    try:
        user_data = client.get_user_context(user_id)
        if user_data:
            enriched.user_display_name = user_data.get("displayName")
            enriched.user_principal_name = user_data.get("userPrincipalName")
            enriched.user_department = user_data.get("department")
            enriched.user_job_title = user_data.get("jobTitle")
            enriched.account_enabled = user_data.get("accountEnabled")
    except Exception as e:
        msg = f"Erreur enrichissement utilisateur {user_id}: {e}"
        logger.warning(msg)
        enriched.enrichment_errors.append(msg)

    # 4. Analyse des logs de connexion
    try:
        signins = client.get_signin_logs(user_id)
        enriched.total_signins = len(signins)
        enriched.recent_failed_signins = _count_failed_signins(signins)
        enriched.suspicious_countries = _find_suspicious_countries(signins)
        enriched.signin_ips = _extract_unique_ips(signins)
    except Exception as e:
        msg = f"Erreur récupération sign-in logs pour {user_id}: {e}"
        logger.warning(msg)
        enriched.enrichment_errors.append(msg)

    # 5. Score de risque composite
    enriched.risk_score = _compute_full_score(enriched)
    enriched.risk_level = _score_to_level(enriched.risk_score)
    enriched.enrichment_complete = True

    logger.info(
        "Alerte '%s' enrichie — utilisateur: %s | score: %d (%s)",
        enriched.title,
        enriched.user_display_name or "inconnu",
        enriched.risk_score,
        enriched.risk_level,
    )
    return enriched


def correlate_alerts_batch(alerts: list, client: GraphSecurityClient) -> list:
    """Enrichit une liste d'alertes et les retourne triées par score décroissant."""
    enriched_alerts = []
    for i, alert in enumerate(alerts, 1):
        logger.info("Enrichissement alerte %d/%d...", i, len(alerts))
        enriched = correlate_alert(alert, client)
        enriched_alerts.append(enriched)

    # Tri par score décroissant → alertes les plus critiques en premier
    return sorted(enriched_alerts, key=lambda a: a.risk_score, reverse=True)


# ── Fonctions privées ────────────────────────────────────────────────────────

def _extract_user_id(alert: dict) -> Optional[str]:
    """Extrait l'ID utilisateur depuis les userStates de l'alerte."""
    for state in alert.get("userStates", []):
        uid = state.get("aadUserId") or state.get("userPrincipalName")
        if uid:
            return uid
    return None


def _count_failed_signins(signins: list) -> int:
    """Compte les connexions ayant échoué (errorCode != 0 dans le status)."""
    return sum(
        1 for s in signins
        if s.get("status", {}).get("errorCode", 0) != 0
    )


def _find_suspicious_countries(signins: list) -> list:
    """
    Détecte les pays de connexion hors de la liste des pays de confiance.

    Cette logique est au cœur de la détection d'impossible travel :
    si un utilisateur se connecte depuis la Suisse et depuis le Nigéria
    dans la même journée, c'est très probablement une compromission de compte.
    """
    countries = set()
    for signin in signins:
        loc = signin.get("location", {})
        country = loc.get("countryOrRegion", "")
        if country:
            countries.add(country)

    return list(countries - scoring_config.trusted_countries)


def _extract_unique_ips(signins: list) -> list:
    """Extrait les adresses IP uniques vues dans les logs de connexion."""
    ips = {s.get("ipAddress") for s in signins if s.get("ipAddress")}
    return list(ips)


def _compute_base_score(enriched: EnrichedAlert) -> int:
    """Score minimal basé uniquement sur la sévérité (quand pas de user_id)."""
    return scoring_config.severity_weights.get(enriched.severity, 0)


def _compute_full_score(enriched: EnrichedAlert) -> int:
    """
    Score composite combinant sévérité, comportement et état du compte.

    Formule :
        score = severity_weight
              + min(failed_signins × 5, 30)    # plafonné pour éviter le bruit
              + suspicious_countries × 10
              + 20 si compte désactivé
    """
    score = scoring_config.severity_weights.get(enriched.severity, 0)

    # Signal comportemental : connexions échouées
    score += min(
        enriched.recent_failed_signins * scoring_config.failed_signin_weight,
        scoring_config.failed_signin_cap,
    )

    # Signal géographique : pays suspects
    score += len(enriched.suspicious_countries) * scoring_config.suspicious_country_weight

    # Signal d'état : compte désactivé mais avec une alerte active = très suspect
    if enriched.account_enabled is False:
        score += scoring_config.disabled_account_penalty

    return score


def _score_to_level(score: int) -> str:
    """Convertit un score numérique en niveau de risque textuel."""
    if score >= scoring_config.score_critical:
        return "CRITICAL"
    if score >= scoring_config.score_high:
        return "HIGH"
    if score >= scoring_config.score_medium:
        return "MEDIUM"
    return "LOW"
