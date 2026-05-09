"""
test_integration.py — Tests d'intégration du pipeline complet.

Ces tests vérifient que les modules fonctionnent bien ensemble,
en utilisant MockGraphClient (les données de démo) sans aucun appel réseau.

Pipeline testé :
    demo_data → correlator → reporter → fichiers de sortie
"""

import json
import unittest
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

from demo_data import generate_demo_alerts, MockGraphClient
from correlator import correlate_alerts_batch
from reporter import generate_report


class TestFullDemoPipeline(unittest.TestCase):

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.tmp_path = Path(self.tmp_dir)

    def test_demo_pipeline_produces_four_enriched_alerts(self):
        """Le pipeline démo produit exactement 4 alertes enrichies."""
        alerts = generate_demo_alerts()
        client = MockGraphClient()
        enriched = correlate_alerts_batch(alerts, client)
        self.assertEqual(len(enriched), 4)

    def test_demo_pipeline_alerts_sorted_by_score(self):
        """Les alertes sont triées par score décroissant."""
        alerts = generate_demo_alerts()
        client = MockGraphClient()
        enriched = correlate_alerts_batch(alerts, client)
        scores = [a.risk_score for a in enriched]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_brute_force_alert_is_critical(self):
        """L'alerte de brute force doit être classée CRITICAL (score > 60)."""
        alerts = [a for a in generate_demo_alerts() if a["id"] == "alert-001-brute-force"]
        self.assertEqual(len(alerts), 1)
        client = MockGraphClient()
        enriched = correlate_alerts_batch(alerts, client)
        alert = enriched[0]
        self.assertGreaterEqual(alert.risk_score, 60)
        self.assertEqual(alert.risk_level, "CRITICAL")
        self.assertEqual(alert.recent_failed_signins, 8)
        self.assertIn("RU", alert.suspicious_countries)

    def test_impossible_travel_alert_is_high_or_above(self):
        """L'alerte d'impossible travel doit être HIGH ou CRITICAL.
        Score : 20 (medium) + 2 pays suspects × 10 + 2 échecs × 5 = 60 → CRITICAL."""
        alerts = [a for a in generate_demo_alerts() if a["id"] == "alert-002-impossible-travel"]
        client = MockGraphClient()
        enriched = correlate_alerts_batch(alerts, client)
        alert = enriched[0]
        self.assertIn(alert.risk_level, ("HIGH", "CRITICAL"))
        self.assertIn("NG", alert.suspicious_countries)
        self.assertIn("CN", alert.suspicious_countries)

    def test_malware_alert_no_user_context(self):
        """L'alerte malware (sans userStates) n'a pas de contexte utilisateur."""
        alerts = [a for a in generate_demo_alerts() if a["id"] == "alert-003-malware"]
        client = MockGraphClient()
        enriched = correlate_alerts_batch(alerts, client)
        alert = enriched[0]
        self.assertIsNone(alert.user_display_name)
        self.assertIsNone(alert.user_id)

    def test_full_pipeline_generates_report_files(self):
        """Le pipeline complet génère les fichiers de rapport attendus."""
        alerts = generate_demo_alerts()
        client = MockGraphClient()
        enriched = correlate_alerts_batch(alerts, client)
        result = generate_report(enriched, output_dir=self.tmp_path)
        self.assertTrue(Path(result["report_path"]).exists())
        self.assertTrue(Path(result["events_path"]).exists())

    def test_jsonl_has_one_line_per_alert(self):
        """Le fichier JSONL a exactement autant de lignes que d'alertes traitées."""
        alerts = generate_demo_alerts()
        client = MockGraphClient()
        enriched = correlate_alerts_batch(alerts, client)
        result = generate_report(enriched, output_dir=self.tmp_path)
        events_path = Path(result["events_path"])
        lines = [l for l in events_path.read_text().strip().split("\n") if l]
        self.assertEqual(len(lines), len(alerts))

    def test_all_jsonl_events_parseable(self):
        """Tous les événements JSONL sont des JSON valides et ont le bon source."""
        alerts = generate_demo_alerts()
        client = MockGraphClient()
        enriched = correlate_alerts_batch(alerts, client)
        result = generate_report(enriched, output_dir=self.tmp_path)
        events_path = Path(result["events_path"])
        for line in events_path.read_text().strip().split("\n"):
            if line:
                obj = json.loads(line)
                self.assertEqual(obj["source"], "graph-security-monitor")

    def test_report_stats_match_alert_counts(self):
        """Les stats du rapport correspondent au nombre d'alertes par niveau."""
        alerts = generate_demo_alerts()
        client = MockGraphClient()
        enriched = correlate_alerts_batch(alerts, client)
        result = generate_report(enriched, output_dir=self.tmp_path)
        stats = result["stats"]
        total_counted = stats["critical"] + stats["high"] + stats["medium"] + stats["low"]
        self.assertEqual(total_counted, stats["total"])
        self.assertEqual(stats["total"], 4)

    def test_jean_martin_enrichment(self):
        """Jean Martin (admin ciblé par brute force) a le bon contexte métier."""
        alerts = [a for a in generate_demo_alerts() if a["id"] == "alert-001-brute-force"]
        client = MockGraphClient()
        enriched = correlate_alerts_batch(alerts, client)[0]
        self.assertEqual(enriched.user_display_name, "Jean Martin")
        self.assertEqual(enriched.user_department, "IT Infrastructure")
        self.assertTrue(enriched.account_enabled)

    def test_enrichment_errors_dont_crash_pipeline(self):
        """Des erreurs d'enrichissement partielles ne font pas planter le pipeline."""
        bad_client = MagicMock()
        bad_client.get_user_context.side_effect = Exception("API unreachable")
        bad_client.get_signin_logs.return_value = []

        alerts = generate_demo_alerts()
        enriched = correlate_alerts_batch(alerts, bad_client)
        # On doit avoir 4 alertes même si l'enrichissement a des erreurs
        self.assertEqual(len(enriched), 4)
        for alert in enriched:
            self.assertTrue(alert.enrichment_complete)


if __name__ == "__main__":
    unittest.main()
