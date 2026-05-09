#!/usr/bin/env python3
"""
main.py — Point d'entrée CLI du pipeline Graph Security Monitor.

Usage :
    # Mode démo (pas besoin de credentials Azure)
    python main.py --demo

    # Mode live avec credentials Azure
    python main.py

    # Mode live, alertes HIGH et CRITICAL uniquement
    python main.py --severity high

    # Mode live, verbose (logs détaillés)
    python main.py --verbose
"""

import argparse
import logging
import sys
from pathlib import Path

from config import azure_config
from auth import GraphAuthenticator, AuthenticationError
from graph_client import GraphSecurityClient, GraphAPIError
from correlator import correlate_alerts_batch
from reporter import generate_report


def setup_logging(verbose: bool = False) -> None:
    """Configure le logging — INFO par défaut, DEBUG si --verbose."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    # Réduire le bruit des libs tierces
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("requests").setLevel(logging.WARNING)


def run_live_pipeline(severity: str | None = None) -> int:
    """
    Pipeline complet avec appels réels à Microsoft Graph API.

    Flux : auth → fetch alerts → enrich → score → report
    Retourne 0 si succès, 1 si erreur.
    """
    logger = logging.getLogger(__name__)

    if not azure_config.is_configured():
        print(
            "\n❌ Credentials Azure non configurés.\n"
            "   Créez un fichier .env à partir de .env.example avec vos valeurs.\n"
            "   Ou lancez en mode démo : python main.py --demo\n"
        )
        return 1

    try:
        auth = GraphAuthenticator(azure_config)
        client = GraphSecurityClient(auth)

        print("\n🔐 Authentification Azure AD...")
        auth.get_token()
        print("✅ Token obtenu.")

        print("\n📡 Récupération des alertes de sécurité depuis Graph API...")
        alerts = client.get_security_alerts(severity=severity)
        print(f"   → {len(alerts)} alerte(s) récupérée(s).")

        if not alerts:
            print(
                "\n⚠️  Aucune alerte retournée par Graph API.\n"
                "   C'est normal avec un tenant personnel vide (pas d'environnement enterprise).\n"
                "   Le pipeline fonctionne correctement — il n'y a simplement rien à traiter.\n"
                "   Utilisez --demo pour voir le pipeline avec des données simulées."
            )

        print("\n🔍 Enrichissement et scoring des alertes...")
        enriched = correlate_alerts_batch(alerts, client)

        print("\n📊 Génération du rapport...")
        result = generate_report(enriched)

        _print_summary(result["stats"])
        print(f"\n📁 Rapport : {result['report_path']}")
        print(f"📁 Événements SIEM : {result['events_path']}")
        return 0

    except AuthenticationError as e:
        print(f"\n❌ Erreur d'authentification : {e}")
        return 1
    except GraphAPIError as e:
        print(f"\n❌ Erreur Graph API : {e}")
        return 1
    except Exception as e:
        logging.getLogger(__name__).exception("Erreur inattendue")
        print(f"\n❌ Erreur inattendue : {e}")
        return 1


def run_demo_pipeline() -> int:
    """
    Pipeline en mode démo : utilise des données simulées réalistes.

    Permet de démontrer le pipeline complet sans credentials Azure.
    Les données simulées reproduisent des scénarios d'attaque réels :
    - Brute force sur un compte admin
    - Connexion depuis un pays suspect
    - Compte désactivé avec alerte active
    """
    from demo_data import generate_demo_alerts, MockGraphClient

    print("\n🎭 Mode démo — données simulées (aucun credential Azure requis)")
    print("   Les alertes représentent des scénarios d'attaque typiques.\n")

    alerts = generate_demo_alerts()
    client = MockGraphClient()

    print(f"📡 {len(alerts)} alerte(s) de démonstration chargée(s).")
    print("\n🔍 Enrichissement et scoring des alertes...")
    enriched = correlate_alerts_batch(alerts, client)

    print("\n📊 Génération du rapport...")
    result = generate_report(enriched, output_dir=Path("output"))

    _print_summary(result["stats"])
    print(f"\n📁 Rapport : {result['report_path']}")
    print(f"📁 Événements SIEM : {result['events_path']}")
    return 0


def _print_summary(stats: dict) -> None:
    """Affiche le résumé coloré dans le terminal."""
    print(f"""
╔══════════════════════════════════╗
║  Résumé du rapport de sécurité   ║
╠══════════════════════════════════╣
║  🔴 CRITICAL : {stats['critical']:<20}║
║  🟠 HIGH     : {stats['high']:<20}║
║  🟡 MEDIUM   : {stats['medium']:<20}║
║  🟢 LOW      : {stats['low']:<20}║
║  ─────────────────────────────  ║
║  Total       : {stats['total']:<20}║
╚══════════════════════════════════╝""")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Graph Security Monitor — Pipeline SOAR Microsoft Graph API",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Lancer avec des données simulées (pas besoin de credentials Azure)",
    )
    parser.add_argument(
        "--severity",
        choices=["high", "medium", "low", "informational"],
        help="Filtrer les alertes par sévérité",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Logs détaillés (DEBUG)",
    )

    args = parser.parse_args()
    setup_logging(args.verbose)

    print("=" * 50)
    print("  Graph Security Monitor — SOAR Pipeline v1.0")
    print("=" * 50)

    if args.demo:
        return run_demo_pipeline()
    else:
        return run_live_pipeline(severity=args.severity)


if __name__ == "__main__":
    sys.exit(main())
