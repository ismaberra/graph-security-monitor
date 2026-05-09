"""
auth.py — Authentification OAuth2 Client Credentials pour Microsoft Graph.

=== Pourquoi ce flux existe ===

OAuth2 définit plusieurs "flux" d'authentification selon le contexte.
Le flux Authorization Code est fait pour les utilisateurs humains (ils voient
une page de login, ils cliquent, ils approuvent). Mais dans un SOAR, le script
tourne en tâche de fond à 3h du matin sans personne devant l'écran.

Le flux Client Credentials résout ce problème : l'application elle-même
s'authentifie avec ses propres credentials (client_id + client_secret),
comme un badge d'accès machine-à-machine. C'est le standard dans toutes
les automatisations en entreprise : CI/CD, Kubernetes, bots, scripts SOAR.

=== Le flow concrètement ===

1. Script → Azure AD : POST /oauth2/v2.0/token avec client_id + client_secret
2. Azure AD → Script : access_token JWT valide 3600 secondes
3. Script → Graph API : GET /security/alerts avec Authorization: Bearer <token>
4. Quand le token expire, on en demande un nouveau (transparentement)
"""

import time
import logging
import requests
from config import AzureConfig

logger = logging.getLogger(__name__)


class AuthenticationError(Exception):
    """Levée quand l'authentification Azure échoue (credentials invalides, réseau, etc.)."""


class GraphAuthenticator:
    """
    Gère l'authentification OAuth2 Client Credentials pour Microsoft Graph.

    Design : le token est mis en cache en mémoire et renouvelé automatiquement
    60 secondes avant expiration (marge de sécurité pour les requêtes longues).
    Ainsi, le reste du code appelle juste get_token() sans se soucier de la
    gestion du cycle de vie du token.
    """

    TOKEN_URL = "https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    SCOPE = "https://graph.microsoft.com/.default"
    TOKEN_REFRESH_MARGIN_SECONDS = 60

    def __init__(self, config: AzureConfig):
        self._config = config
        self._token: str | None = None
        self._token_expiry: float = 0.0

    def get_token(self) -> str:
        """
        Retourne un access_token valide, en le rafraîchissant si nécessaire.

        La marge de 60s avant expiration évite les race conditions où un token
        serait valide au moment du check mais expiré au moment de la requête API.
        """
        if self._token and time.time() < self._token_expiry - self.TOKEN_REFRESH_MARGIN_SECONDS:
            return self._token

        return self._fetch_new_token()

    def _fetch_new_token(self) -> str:
        """Demande un nouveau token à Azure AD via Client Credentials."""
        url = self.TOKEN_URL.format(tenant_id=self._config.tenant_id)
        payload = {
            "grant_type": "client_credentials",
            "client_id": self._config.client_id,
            "client_secret": self._config.client_secret,
            "scope": self.SCOPE,
        }

        try:
            response = requests.post(url, data=payload, timeout=15)
        except requests.exceptions.ConnectionError as e:
            raise AuthenticationError(f"Impossible de joindre Azure AD : {e}") from e
        except requests.exceptions.Timeout:
            raise AuthenticationError("Timeout lors de la requête d'authentification Azure AD")

        if response.status_code == 401:
            raise AuthenticationError(
                "Credentials invalides (401). Vérifiez client_id et client_secret dans .env"
            )
        if response.status_code == 400:
            error_data = response.json()
            raise AuthenticationError(
                f"Erreur d'authentification Azure ({error_data.get('error')}): "
                f"{error_data.get('error_description', 'Vérifiez tenant_id')}"
            )

        response.raise_for_status()
        data = response.json()

        self._token = data["access_token"]
        self._token_expiry = time.time() + data["expires_in"]

        logger.info(
            "Token Azure obtenu (expire dans %d secondes)", data["expires_in"]
        )
        return self._token
