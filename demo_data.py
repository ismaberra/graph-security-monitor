"""
demo_data.py — Données simulées pour le mode démo.

Ce module génère des alertes et logs de connexion fictifs mais réalistes,
reproduisant des scénarios d'attaque que l'on retrouve dans tout SOC :

Scénario 1 — Brute Force + Compromission (CRITICAL)
    → Compte admin ciblé par du brute force, connexion réussie depuis la Russie
    → Score élevé : sévérité HIGH + 8 connexions échouées + pays suspect

Scénario 2 — Impossible Travel (HIGH)
    → Employé connecté depuis Lausanne et Lagos dans la même heure
    → Score élevé : sévérité MEDIUM + 2 pays suspects

Scénario 3 — Malware Détecté (MEDIUM)
    → Alerte Defender sur un poste (sans utilisateur identifié)
    → Score basé uniquement sur la sévérité

Scénario 4 — Activité Anormale (LOW)
    → Quelques connexions échouées, bruit classique
    → Score faible

Le MockGraphClient implémente exactement la même interface que GraphSecurityClient,
ce qui permet de substituer les vraies données API par des données simulées
sans changer une ligne du code de corrélation.
"""

from datetime import datetime, timedelta, timezone


def _ts(hours_ago: int = 0) -> str:
    """Génère un timestamp ISO 8601 UTC."""
    dt = datetime.now(timezone.utc) - timedelta(hours=hours_ago)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_demo_alerts() -> list:
    """
    Retourne une liste d'alertes simulées au format Microsoft Graph API.

    Le format reproduit exactement la structure JSON retournée par
    GET /security/alerts_v2, incluant les champs userStates qui permettent
    d'identifier l'utilisateur ciblé.
    """
    return [
        # ── Scénario 1 : Brute Force puis Compromission ─────────────────────
        {
            "id": "alert-001-brute-force",
            "title": "Successful sign-in after multiple failures",
            "severity": "high",
            "category": "CredentialAccess",
            "createdDateTime": _ts(hours_ago=2),
            "description": (
                "A user successfully authenticated after 8 failed attempts "
                "within 10 minutes from IP 185.220.101.47 (Russia)."
            ),
            "status": "new",
            "recommendedActions": ["Disable account", "Reset password", "Review MFA"],
            "userStates": [
                {
                    "aadUserId": "user-admin-001",
                    "userPrincipalName": "j.martin@contoso.ch",
                }
            ],
        },
        # ── Scénario 2 : Impossible Travel ──────────────────────────────────
        {
            "id": "alert-002-impossible-travel",
            "title": "Impossible travel activity",
            "severity": "medium",
            "category": "SuspiciousActivity",
            "createdDateTime": _ts(hours_ago=5),
            "description": (
                "User signed in from Lausanne, CH at 08:00 and from Lagos, NG "
                "at 09:15. Physical travel between these locations is impossible."
            ),
            "status": "new",
            "recommendedActions": ["Confirm with user", "Review recent activity"],
            "userStates": [
                {
                    "aadUserId": "user-finance-002",
                    "userPrincipalName": "a.dubois@contoso.ch",
                }
            ],
        },
        # ── Scénario 3 : Malware Détecté (sans utilisateur) ─────────────────
        {
            "id": "alert-003-malware",
            "title": "Malware detected on endpoint",
            "severity": "high",
            "category": "Malware",
            "createdDateTime": _ts(hours_ago=8),
            "description": (
                "Microsoft Defender detected Trojan:Win32/AgentTesla on workstation "
                "CONTOSO-WS-042. File quarantined, investigation recommended."
            ),
            "status": "inProgress",
            "recommendedActions": ["Isolate device", "Full disk scan", "Check lateral movement"],
            "userStates": [],  # alerte machine, pas utilisateur directement identifié
        },
        # ── Scénario 4 : Activité Suspecte Mineure ──────────────────────────
        {
            "id": "alert-004-suspicious-signin",
            "title": "Sign-in from unfamiliar location",
            "severity": "low",
            "category": "SuspiciousActivity",
            "createdDateTime": _ts(hours_ago=12),
            "description": "User signed in from a new location not seen in the past 30 days.",
            "status": "new",
            "recommendedActions": ["Monitor account activity"],
            "userStates": [
                {
                    "aadUserId": "user-dev-003",
                    "userPrincipalName": "r.garcia@contoso.ch",
                }
            ],
        },
    ]


# ── Données d'enrichissement par utilisateur ────────────────────────────────

_USER_PROFILES = {
    "user-admin-001": {
        "id": "user-admin-001",
        "displayName": "Jean Martin",
        "userPrincipalName": "j.martin@contoso.ch",
        "mail": "j.martin@contoso.ch",
        "department": "IT Infrastructure",
        "jobTitle": "Senior Systems Administrator",
        "accountEnabled": True,
    },
    "user-finance-002": {
        "id": "user-finance-002",
        "displayName": "Amélie Dubois",
        "userPrincipalName": "a.dubois@contoso.ch",
        "mail": "a.dubois@contoso.ch",
        "department": "Finance",
        "jobTitle": "Financial Controller",
        "accountEnabled": True,
    },
    "user-dev-003": {
        "id": "user-dev-003",
        "displayName": "Rafael Garcia",
        "userPrincipalName": "r.garcia@contoso.ch",
        "mail": "r.garcia@contoso.ch",
        "department": "Software Engineering",
        "jobTitle": "Backend Developer",
        "accountEnabled": True,
    },
}


_SIGNIN_LOGS = {
    # Jean Martin (admin) : brute force puis connexion réussie depuis RU
    "user-admin-001": [
        {
            "id": f"signin-admin-{i}",
            "createdDateTime": _ts(hours_ago=3),
            "userId": "user-admin-001",
            "userPrincipalName": "j.martin@contoso.ch",
            "status": {"errorCode": 50126, "failureReason": "Invalid username or password"},
            "location": {"countryOrRegion": "RU", "city": "Moscow"},
            "ipAddress": "185.220.101.47",
            "riskDetail": "none",
        }
        for i in range(8)  # 8 tentatives échouées
    ] + [
        {
            "id": "signin-admin-success",
            "createdDateTime": _ts(hours_ago=2),
            "userId": "user-admin-001",
            "userPrincipalName": "j.martin@contoso.ch",
            "status": {"errorCode": 0},  # succès
            "location": {"countryOrRegion": "RU", "city": "Moscow"},
            "ipAddress": "185.220.101.47",
            "riskDetail": "userPassedMFADrivenByRiskBasedPolicy",
        },
        {
            "id": "signin-admin-normal",
            "createdDateTime": _ts(hours_ago=26),
            "userId": "user-admin-001",
            "userPrincipalName": "j.martin@contoso.ch",
            "status": {"errorCode": 0},
            "location": {"countryOrRegion": "CH", "city": "Lausanne"},
            "ipAddress": "195.65.32.10",
            "riskDetail": "none",
        },
    ],
    # Amélie Dubois (finance) : impossible travel CH → NG
    # Score attendu : 20 (medium) + 2 pays suspects (NG + CN) × 10 + 2 échecs × 5 = 60 → CRITICAL
    "user-finance-002": [
        {
            "id": "signin-finance-ch",
            "createdDateTime": _ts(hours_ago=6),
            "userId": "user-finance-002",
            "userPrincipalName": "a.dubois@contoso.ch",
            "status": {"errorCode": 0},
            "location": {"countryOrRegion": "CH", "city": "Geneva"},
            "ipAddress": "195.65.42.1",
            "riskDetail": "none",
        },
        {
            "id": "signin-finance-ng",
            "createdDateTime": _ts(hours_ago=5),
            "userId": "user-finance-002",
            "userPrincipalName": "a.dubois@contoso.ch",
            "status": {"errorCode": 0},
            "location": {"countryOrRegion": "NG", "city": "Lagos"},
            "ipAddress": "41.58.114.22",
            "riskDetail": "confirmedSafe",
        },
        {
            # Second pays suspect : même compte vu depuis la Chine dans la semaine
            "id": "signin-finance-cn",
            "createdDateTime": _ts(hours_ago=48),
            "userId": "user-finance-002",
            "userPrincipalName": "a.dubois@contoso.ch",
            "status": {"errorCode": 0},
            "location": {"countryOrRegion": "CN", "city": "Shanghai"},
            "ipAddress": "202.96.128.86",
            "riskDetail": "none",
        },
        {
            "id": "signin-finance-failed-1",
            "createdDateTime": _ts(hours_ago=7),
            "userId": "user-finance-002",
            "userPrincipalName": "a.dubois@contoso.ch",
            "status": {"errorCode": 50055, "failureReason": "Expired password"},
            "location": {"countryOrRegion": "CH", "city": "Geneva"},
            "ipAddress": "195.65.42.1",
            "riskDetail": "none",
        },
        {
            "id": "signin-finance-failed-2",
            "createdDateTime": _ts(hours_ago=7),
            "userId": "user-finance-002",
            "userPrincipalName": "a.dubois@contoso.ch",
            "status": {"errorCode": 50126, "failureReason": "Invalid username or password"},
            "location": {"countryOrRegion": "NG", "city": "Lagos"},
            "ipAddress": "41.58.114.22",
            "riskDetail": "none",
        },
    ],
    # Rafael Garcia (dev) : activité normale, une connexion depuis ES (voyage)
    "user-dev-003": [
        {
            "id": f"signin-dev-{i}",
            "createdDateTime": _ts(hours_ago=i * 24),
            "userId": "user-dev-003",
            "userPrincipalName": "r.garcia@contoso.ch",
            "status": {"errorCode": 0},
            "location": {"countryOrRegion": "CH", "city": "Zurich"},
            "ipAddress": "194.230.157.12",
            "riskDetail": "none",
        }
        for i in range(1, 5)
    ] + [
        {
            "id": "signin-dev-es",
            "createdDateTime": _ts(hours_ago=13),
            "userId": "user-dev-003",
            "userPrincipalName": "r.garcia@contoso.ch",
            "status": {"errorCode": 0},
            "location": {"countryOrRegion": "ES", "city": "Barcelona"},
            "ipAddress": "83.36.48.180",
            "riskDetail": "none",
        }
    ],
}


class MockGraphClient:
    """
    Client Graph simulé pour le mode démo et les tests.

    Implémente la même interface que GraphSecurityClient (duck typing).
    Le reste du pipeline (correlator, reporter) ne voit pas la différence.

    C'est le pattern du "Test Double" / "Fake Object" en testing :
    on remplace le vrai client HTTP par un faux qui retourne des données connues,
    ce qui rend les tests déterministes et rapides (pas d'appels réseau).
    """

    def get_user_context(self, user_id: str) -> dict:
        """Retourne le profil simulé d'un utilisateur."""
        return _USER_PROFILES.get(user_id, {})

    def get_signin_logs(self, user_id: str, days_back: int = 7, top: int = 50) -> list:
        """Retourne les logs de connexion simulés d'un utilisateur."""
        return _SIGNIN_LOGS.get(user_id, [])
