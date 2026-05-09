"""
test_correlator.py — Tests unitaires pour le moteur d'enrichissement et scoring.

Ces tests sont les plus importants du projet : ils vérifient la logique métier
qui détermine les scores de risque et les décisions d'escalade.
"""

import unittest
from unittest.mock import MagicMock

from correlator import (
    correlate_alert,
    correlate_alerts_batch,
    _count_failed_signins,
    _find_suspicious_countries,
    _extract_unique_ips,
    _score_to_level,
)
from config import scoring_config


def make_alert(
    alert_id: str = "alert-001",
    title: str = "Test Alert",
    severity: str = "medium",
    category: str = "Test",
    user_id: str = "user-001",
) -> dict:
    """Construit une alerte minimale au format Graph API."""
    alert = {
        "id": alert_id,
        "title": title,
        "severity": severity,
        "category": category,
        "createdDateTime": "2024-01-15T10:00:00Z",
        "description": "Test description",
        "status": "new",
        "userStates": [],
    }
    if user_id:
        alert["userStates"].append({"aadUserId": user_id})
    return alert


def make_mock_client(user_data: dict = None, signins: list = None) -> MagicMock:
    """
    Simule un GraphSecurityClient avec des données contrôlées.

    Note: on utilise `is None` (pas `or`) pour distinguer
    un user_data={} vide (user non trouvé) de user_data=None (non renseigné).
    """
    client = MagicMock()
    if user_data is None:
        user_data = {
            "displayName": "Test User",
            "department": "IT",
            "accountEnabled": True,
        }
    client.get_user_context.return_value = user_data
    client.get_signin_logs.return_value = signins if signins is not None else []
    return client


class TestCorrelateAlert(unittest.TestCase):

    def test_basic_enrichment(self):
        """Un alert avec un utilisateur est correctement enrichi."""
        enriched = correlate_alert(make_alert(), make_mock_client())
        self.assertEqual(enriched.alert_id, "alert-001")
        self.assertEqual(enriched.title, "Test Alert")
        self.assertEqual(enriched.user_display_name, "Test User")
        self.assertEqual(enriched.user_department, "IT")
        self.assertTrue(enriched.account_enabled)
        self.assertTrue(enriched.enrichment_complete)

    def test_no_user_state_skip_enrichment(self):
        """Alerte sans userStates → enrichissement utilisateur skippé, score basé sur sévérité."""
        alert = make_alert(user_id=None)
        alert["userStates"] = []
        enriched = correlate_alert(alert, make_mock_client())
        self.assertIsNone(enriched.user_display_name)
        self.assertIsNone(enriched.user_id)
        self.assertTrue(enriched.enrichment_complete)
        # Score = sévérité medium = 20
        self.assertEqual(enriched.risk_score, 20)

    def test_high_severity_base_score(self):
        """Alerte HIGH sans autres signaux → score = 40."""
        enriched = correlate_alert(
            make_alert(severity="high"),
            make_mock_client(signins=[]),
        )
        self.assertEqual(enriched.risk_score, 40)

    def test_failed_signins_add_to_score(self):
        """Connexions échouées augmentent le score (plafond à 30)."""
        failed_signins = [
            {"status": {"errorCode": 50126}, "location": {"countryOrRegion": "CH"}, "ipAddress": "1.1.1.1"}
            for _ in range(10)  # 10 échecs × 5 = 50, mais plafonné à 30
        ]
        enriched = correlate_alert(
            make_alert(severity="medium"),  # base 20
            make_mock_client(signins=failed_signins),
        )
        # 20 (medium) + 30 (cap) = 50
        self.assertEqual(enriched.risk_score, 50)
        self.assertEqual(enriched.recent_failed_signins, 10)

    def test_suspicious_countries_add_to_score(self):
        """Pays suspects dans les logs augmentent le score de 10 par pays."""
        signins_suspicious = [
            {"status": {"errorCode": 0}, "location": {"countryOrRegion": "RU"}, "ipAddress": "185.1.1.1"},
            {"status": {"errorCode": 0}, "location": {"countryOrRegion": "KP"}, "ipAddress": "45.1.1.1"},
        ]
        enriched = correlate_alert(
            make_alert(severity="low"),  # base 10
            make_mock_client(signins=signins_suspicious),
        )
        self.assertEqual(len(enriched.suspicious_countries), 2)
        # 10 (low) + 2 × 10 (pays suspects) = 30
        self.assertEqual(enriched.risk_score, 30)

    def test_disabled_account_adds_penalty(self):
        """Compte désactivé avec alerte active : +20 points de risque."""
        enriched = correlate_alert(
            make_alert(severity="medium"),  # base 20
            make_mock_client(user_data={
                "displayName": "Locked User",
                "accountEnabled": False,
                "department": "IT",
            }),
        )
        # 20 (medium) + 20 (compte désactivé) = 40
        self.assertEqual(enriched.risk_score, 40)
        self.assertFalse(enriched.account_enabled)

    def test_critical_score_composite(self):
        """Scénario brute force : score CRITICAL avec plusieurs signaux combinés."""
        failed_signins = [
            {"status": {"errorCode": 50126}, "location": {"countryOrRegion": "RU"}, "ipAddress": "185.1.1.1"}
            for _ in range(8)  # 8 × 5 = 40, plafonné à 30
        ]
        enriched = correlate_alert(
            make_alert(severity="high"),  # base 40
            make_mock_client(
                user_data={"displayName": "Admin", "accountEnabled": True, "department": "IT"},
                signins=failed_signins,
            ),
        )
        # 40 (high) + 30 (cap failed) + 10 (RU suspect) = 80
        self.assertEqual(enriched.risk_score, 80)
        self.assertEqual(enriched.risk_level, "CRITICAL")

    def test_enrichment_errors_recorded(self):
        """Les erreurs d'enrichissement sont enregistrées mais n'arrêtent pas le pipeline."""
        client = MagicMock()
        client.get_user_context.side_effect = Exception("Network error")
        client.get_signin_logs.return_value = []
        enriched = correlate_alert(make_alert(), client)
        self.assertGreater(len(enriched.enrichment_errors), 0)
        self.assertTrue(enriched.enrichment_complete)  # on continue malgré l'erreur

    def test_user_not_found_returns_empty_context(self):
        """Utilisateur introuvable dans Entra ID → user_display_name=None."""
        enriched = correlate_alert(
            make_alert(),
            make_mock_client(user_data={}),  # dict vide = utilisateur non trouvé
        )
        self.assertIsNone(enriched.user_display_name)


class TestCorrelateAlertsBatch(unittest.TestCase):

    def test_sorted_by_risk_score_descending(self):
        """Les alertes enrichies sont triées du score le plus élevé au plus faible."""
        alerts = [
            make_alert(alert_id="low-risk", severity="low", user_id=None),
            make_alert(alert_id="high-risk", severity="high", user_id=None),
            make_alert(alert_id="medium-risk", severity="medium", user_id=None),
        ]
        results = correlate_alerts_batch(alerts, make_mock_client())
        scores = [r.risk_score for r in results]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual(results[0].alert_id, "high-risk")


class TestHelperFunctions(unittest.TestCase):

    def test_count_failed_signins_zero(self):
        """Toutes les connexions réussies → 0 échecs."""
        signins = [{"status": {"errorCode": 0}} for _ in range(5)]
        self.assertEqual(_count_failed_signins(signins), 0)

    def test_count_failed_signins_mixed(self):
        """Mélange connexions réussies et échouées."""
        signins = [
            {"status": {"errorCode": 0}},
            {"status": {"errorCode": 50126}},
            {"status": {"errorCode": 50055}},
        ]
        self.assertEqual(_count_failed_signins(signins), 2)

    def test_find_suspicious_countries_excludes_trusted(self):
        """Les pays de confiance (CH, FR, DE...) ne sont pas dans les suspects."""
        signins = [
            {"location": {"countryOrRegion": "CH"}},
            {"location": {"countryOrRegion": "FR"}},
            {"location": {"countryOrRegion": "RU"}},  # suspect
        ]
        suspects = _find_suspicious_countries(signins)
        self.assertIn("RU", suspects)
        self.assertNotIn("CH", suspects)
        self.assertNotIn("FR", suspects)

    def test_find_suspicious_countries_empty_if_all_trusted(self):
        """Aucun pays suspect si toutes les connexions viennent de pays connus."""
        signins = [
            {"location": {"countryOrRegion": "CH"}},
            {"location": {"countryOrRegion": "DE"}},
        ]
        self.assertEqual(_find_suspicious_countries(signins), [])

    def test_extract_unique_ips(self):
        """Les IPs dupliquées sont dédupliquées."""
        signins = [
            {"ipAddress": "1.2.3.4"},
            {"ipAddress": "1.2.3.4"},  # dupliqué
            {"ipAddress": "5.6.7.8"},
            {"ipAddress": None},
        ]
        ips = _extract_unique_ips(signins)
        self.assertEqual(len(ips), 2)
        self.assertIn("1.2.3.4", ips)

    def test_score_to_level_critical(self):
        self.assertEqual(_score_to_level(70), "CRITICAL")
        self.assertEqual(_score_to_level(60), "CRITICAL")

    def test_score_to_level_high(self):
        self.assertEqual(_score_to_level(50), "HIGH")
        self.assertEqual(_score_to_level(40), "HIGH")

    def test_score_to_level_medium(self):
        self.assertEqual(_score_to_level(30), "MEDIUM")
        self.assertEqual(_score_to_level(20), "MEDIUM")

    def test_score_to_level_low(self):
        self.assertEqual(_score_to_level(10), "LOW")
        self.assertEqual(_score_to_level(0), "LOW")


if __name__ == "__main__":
    unittest.main()
