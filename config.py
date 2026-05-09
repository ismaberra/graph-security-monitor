"""
config.py — Chargement et validation de la configuration.

Ce module centralise la gestion de la configuration du projet.
En production, les secrets ne sont jamais en dur dans le code :
ils viennent de variables d'environnement ou d'un secret manager
(Azure Key Vault, HashiCorp Vault).

Bonne pratique SOAR : toutes les valeurs configurables (seuils de risque,
pays autorisés, pagination) sont centralisées ici — pas éparpillées dans
le code. Ça permet aux analystes SOC de les ajuster sans modifier le code.
"""

import os
from dataclasses import dataclass, field
from dotenv import load_dotenv

load_dotenv()


@dataclass
class AzureConfig:
    """Credentials Azure pour l'authentification OAuth2 Client Credentials."""
    tenant_id: str
    client_id: str
    client_secret: str

    @classmethod
    def from_env(cls) -> "AzureConfig":
        """Charge la config depuis les variables d'environnement."""
        tenant_id = os.getenv("AZURE_TENANT_ID", "")
        client_id = os.getenv("AZURE_CLIENT_ID", "")
        client_secret = os.getenv("AZURE_CLIENT_SECRET", "")
        return cls(
            tenant_id=tenant_id,
            client_id=client_id,
            client_secret=client_secret,
        )

    def is_configured(self) -> bool:
        """Vérifie si les credentials sont présents (pas vides et pas les placeholders)."""
        placeholders = {"your-tenant-id-here", "your-client-id-here", "your-client-secret-here", ""}
        return (
            self.tenant_id not in placeholders
            and self.client_id not in placeholders
            and self.client_secret not in placeholders
        )


@dataclass
class ScoringConfig:
    """
    Paramètres du moteur de scoring des alertes.

    Ces seuils sont calibrés pour un contexte SOC suisse type.
    Un SOC d'une banque aura des seuils plus bas (plus sensibles),
    une startup des seuils plus élevés (moins de bruit).
    """

    # Pays considérés comme "normaux" pour connexions (contexte Suisse)
    trusted_countries: set = field(default_factory=lambda: {"CH", "FR", "DE", "AT", "IT", "LU"})

    # Points de risque selon la sévérité de l'alerte source
    severity_weights: dict = field(default_factory=lambda: {
        "high": 40,
        "medium": 20,
        "low": 10,
        "informational": 0,
    })

    # Points additionnels par connexion échouée récente (plafonné à 30)
    failed_signin_weight: int = 5
    failed_signin_cap: int = 30

    # Points par pays suspect détecté dans les logs
    suspicious_country_weight: int = 10

    # Points si le compte est désactivé au moment de l'alerte
    disabled_account_penalty: int = 20

    # Seuils de décision finale
    score_critical: int = 60    # >= 60 → CRITICAL
    score_high: int = 40        # >= 40 → HIGH
    score_medium: int = 20      # >= 20 → MEDIUM


@dataclass
class GraphConfig:
    """Paramètres des appels à l'API Microsoft Graph."""
    base_url: str = "https://graph.microsoft.com/v1.0"
    alerts_top: int = 50          # Nb max d'alertes à récupérer
    signin_days_back: int = 7     # Fenêtre temporelle des logs de connexion
    signin_top: int = 50          # Nb max de logs de connexion par utilisateur


# Instances globales — importées directement dans les modules
azure_config = AzureConfig.from_env()
scoring_config = ScoringConfig()
graph_config = GraphConfig()
