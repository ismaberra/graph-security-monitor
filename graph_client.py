"""
graph_client.py — Client pour les endpoints de sécurité de Microsoft Graph API.

=== Architecture de Microsoft Graph ===

Graph API est le point d'entrée unique pour tout l'écosystème Microsoft 365.
Un seul domaine (graph.microsoft.com), un seul token OAuth2, des dizaines
de services accessibles : Entra ID, Defender, Sentinel, Exchange, Teams...

Pour un SOC, les endpoints pertinents sont :
- /security/alerts_v2        : alertes générées par Defender, Sentinel, Entra ID
- /auditLogs/signIns         : chaque connexion de chaque utilisateur (IP, pays, résultat)
- /users/{id}                : profil d'un utilisateur (département, rôle, statut)
- /identity/riskyUsers       : utilisateurs flagués à risque par l'IA de Microsoft

=== Pagination ===

Graph API pagine ses résultats (max 1000 par page en général). Les réponses
incluent un champ "@odata.nextLink" quand il y a une page suivante. Notre
client gère ça automatiquement via _paginate().

=== Gestion des erreurs ===

Les erreurs API sont structurées en JSON avec un champ "error.code".
On distingue les erreurs récupérables (429 rate limit, 503 temporaire)
des erreurs fatales (401 token invalide, 403 permission manquante).
"""

import time
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

import requests

from auth import GraphAuthenticator
from config import graph_config

logger = logging.getLogger(__name__)


class GraphAPIError(Exception):
    """Levée quand l'API Graph retourne une erreur non récupérable."""

    def __init__(self, status_code: int, error_code: str, message: str):
        self.status_code = status_code
        self.error_code = error_code
        super().__init__(f"Graph API {status_code} [{error_code}]: {message}")


class GraphSecurityClient:
    """
    Client pour les endpoints de sécurité de Microsoft Graph API.

    Chaque méthode correspond à un endpoint Graph et retourne des données
    Python normalisées (listes de dicts), pas les objets JSON bruts — ce qui
    facilite les tests unitaires (pas besoin de mocker requests directement).
    """

    def __init__(self, authenticator: GraphAuthenticator):
        self._auth = authenticator
        self._session = requests.Session()

    def _headers(self) -> dict:
        return {
            "Authorization": f"Bearer {self._auth.get_token()}",
            "Content-Type": "application/json",
        }

    def _get(self, url: str, params: Optional[dict] = None) -> dict:
        """
        Exécute un GET avec gestion des erreurs et retry sur rate limit.

        Graph API retourne 429 quand on dépasse le quota. On respecte le
        header Retry-After (valeur en secondes indiquée par Microsoft).
        En production, on utiliserait tenacity pour un backoff exponentiel
        complet, mais cette implémentation couvre les cas nominaux.
        """
        response = self._session.get(url, headers=self._headers(), params=params, timeout=30)

        if response.status_code == 429:
            retry_after = int(response.headers.get("Retry-After", 30))
            logger.warning("Rate limit Graph API, attente %ds...", retry_after)
            time.sleep(retry_after)
            response = self._session.get(url, headers=self._headers(), params=params, timeout=30)

        if response.status_code == 403:
            raise GraphAPIError(
                403,
                "Forbidden",
                "Permission manquante. Vérifiez les API permissions de l'app Azure "
                "(SecurityAlert.Read.All, AuditLog.Read.All, User.Read.All) "
                "et que l'admin consent a été accordé.",
            )
        if response.status_code == 401:
            raise GraphAPIError(401, "Unauthorized", "Token invalide ou expiré.")

        if not response.ok:
            try:
                err = response.json().get("error", {})
                raise GraphAPIError(response.status_code, err.get("code", "Unknown"), err.get("message", ""))
            except (ValueError, KeyError):
                response.raise_for_status()

        return response.json()

    def _paginate(self, url: str, params: Optional[dict] = None) -> list:
        """
        Parcourt toutes les pages d'un endpoint paginé par odata.nextLink.

        Graph API limite les réponses à N éléments par page et fournit
        un URL "@odata.nextLink" pour la page suivante. Sans cette gestion,
        on raterait les alertes au-delà de la première page.
        """
        results = []
        current_url = url
        current_params = params

        while current_url:
            data = self._get(current_url, current_params)
            results.extend(data.get("value", []))
            current_url = data.get("@odata.nextLink")
            current_params = None  # nextLink inclut déjà les params

        return results

    # ── Endpoints publics ────────────────────────────────────────────────────

    def get_security_alerts(
        self,
        top: int = graph_config.alerts_top,
        severity: Optional[str] = None,
    ) -> list:
        """
        Récupère les alertes de sécurité depuis /security/alerts_v2.

        alerts_v2 est la version unifiée qui agrège les alertes de toutes
        les sources Microsoft : Defender for Endpoint, Defender for Identity,
        Defender for Cloud Apps, Microsoft Sentinel, et Entra ID Protection.

        Avec un compte personal gratuit, cet endpoint retourne une liste vide
        (pas d'environnement enterprise configuré). C'est normal — le projet
        démontre la logique du pipeline, pas la présence de vraies alertes.
        """
        params: dict = {
            "$top": top,
            "$orderby": "createdDateTime desc",
            "$select": (
                "id,title,severity,category,createdDateTime,"
                "description,recommendedActions,userStates,"
                "networkConnections,status"
            ),
        }
        if severity:
            params["$filter"] = f"severity eq '{severity}'"

        url = f"{graph_config.base_url}/security/alerts_v2"
        logger.info("Récupération des alertes de sécurité (top=%d)...", top)
        return self._paginate(url, params)

    def get_user_context(self, user_id: str) -> dict:
        """
        Enrichit une alerte avec le profil de l'utilisateur impliqué.

        Savoir que l'alerte concerne "Jean Dupont, comptable au département Finance"
        vs "svc-prod-deploy, compte de service CI/CD" change complètement la
        priorité de réponse. C'est l'enrichissement contextuel au cœur du SOAR.

        Retourne {} si l'utilisateur n'est pas trouvé (compte supprimé, ID invalide).
        """
        url = f"{graph_config.base_url}/users/{user_id}"
        params = {
            "$select": "id,displayName,mail,department,jobTitle,accountEnabled,userPrincipalName"
        }
        try:
            data = self._get(url, params)
            return data
        except GraphAPIError as e:
            if e.status_code == 404:
                logger.warning("Utilisateur %s introuvable dans Entra ID", user_id)
                return {}
            raise

    def get_signin_logs(
        self,
        user_id: str,
        days_back: int = graph_config.signin_days_back,
        top: int = graph_config.signin_top,
    ) -> list:
        """
        Récupère les logs de connexion récents d'un utilisateur.

        Ces logs permettent de détecter :
        - Brute force : beaucoup de connexions échouées en peu de temps
        - Impossible travel : connexion depuis Lagos 2h après une depuis Lausanne
        - Connexions depuis des pays inhabituels (C2 via VPN compromis)
        - Plusieurs connexions simultanées depuis des pays différents

        Requiert la permission AuditLog.Read.All et Azure AD Premium P1.
        Sans licence Premium, l'endpoint retourne une erreur 403.
        """
        since = (datetime.now(timezone.utc) - timedelta(days=days_back)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        url = f"{graph_config.base_url}/auditLogs/signIns"
        params = {
            "$filter": f"userId eq '{user_id}' and createdDateTime ge {since}",
            "$top": top,
            "$orderby": "createdDateTime desc",
            "$select": "id,createdDateTime,userId,userPrincipalName,status,location,ipAddress,riskDetail",
        }
        try:
            return self._paginate(url, params)
        except GraphAPIError as e:
            if e.status_code == 403:
                logger.warning(
                    "Impossible de récupérer les logs de connexion (403). "
                    "Azure AD Premium P1 requis pour auditLogs/signIns."
                )
                return []
            raise
