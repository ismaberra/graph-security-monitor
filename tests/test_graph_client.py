"""
test_graph_client.py — Tests unitaires pour GraphSecurityClient.

Stratégie :
    - On mocke l'authenticator (get_token retourne un fake token)
    - On mocke requests.Session.get pour simuler les réponses Graph
    - On teste la pagination, la gestion des erreurs 403/404/429
    - On teste que les bons params $filter/$select sont passés
"""

import unittest
from unittest.mock import MagicMock, patch

from graph_client import GraphSecurityClient, GraphAPIError


def make_mock_auth(token: str = "fake-bearer-token") -> MagicMock:
    """Simule un GraphAuthenticator qui retourne toujours le même token."""
    auth = MagicMock()
    auth.get_token.return_value = token
    return auth


def make_http_response(status_code: int = 200, body: dict = None) -> MagicMock:
    """Simule une réponse HTTP."""
    resp = MagicMock()
    resp.status_code = status_code
    resp.ok = (status_code < 400)
    resp.json.return_value = body or {}
    resp.headers = {}
    return resp


class TestGetSecurityAlerts(unittest.TestCase):

    def _make_client(self):
        return GraphSecurityClient(make_mock_auth())

    def test_returns_alerts_list(self):
        """get_security_alerts retourne la liste des alertes depuis la réponse Graph."""
        alerts = [
            {"id": "a1", "title": "Alert 1", "severity": "high"},
            {"id": "a2", "title": "Alert 2", "severity": "medium"},
        ]
        client = self._make_client()
        with patch.object(client._session, "get", return_value=make_http_response(200, {"value": alerts})):
            result = client.get_security_alerts()
        self.assertEqual(result, alerts)

    def test_returns_empty_list_when_no_alerts(self):
        """Retourne [] si Graph répond avec une liste vide (tenant vide)."""
        client = self._make_client()
        with patch.object(client._session, "get", return_value=make_http_response(200, {"value": []})):
            result = client.get_security_alerts()
        self.assertEqual(result, [])

    def test_pagination_follows_next_link(self):
        """Si @odata.nextLink est présent, le client récupère automatiquement la page suivante."""
        page1 = {
            "value": [{"id": "a1"}],
            "@odata.nextLink": "https://graph.microsoft.com/next-page"
        }
        page2 = {"value": [{"id": "a2"}]}

        mock_get = MagicMock(side_effect=[
            make_http_response(200, page1),
            make_http_response(200, page2),
        ])

        client = self._make_client()
        with patch.object(client._session, "get", mock_get):
            result = client.get_security_alerts()

        self.assertEqual(len(result), 2)
        self.assertEqual(mock_get.call_count, 2)  # deux pages récupérées

    def test_raises_graph_api_error_on_403(self):
        """Un 403 lève GraphAPIError avec un message qui mentionne les permissions."""
        client = self._make_client()
        with patch.object(client._session, "get", return_value=make_http_response(403)):
            with self.assertRaises(GraphAPIError) as ctx:
                client.get_security_alerts()
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertIn("Permission", str(ctx.exception))

    def test_severity_filter_adds_filter_param(self):
        """Le paramètre severity génère bien un $filter dans la requête."""
        client = self._make_client()
        with patch.object(client._session, "get", return_value=make_http_response(200, {"value": []})) as mock_get:
            client.get_security_alerts(severity="high")
        call_params = mock_get.call_args[1]["params"]
        self.assertIn("$filter", call_params)
        self.assertIn("high", call_params["$filter"])

    def test_rate_limit_retry(self):
        """Un 429 est suivi d'un retry automatique après Retry-After."""
        rate_limit_resp = make_http_response(429, {})
        rate_limit_resp.headers = {"Retry-After": "1"}
        success_resp = make_http_response(200, {"value": [{"id": "a1"}]})

        client = self._make_client()
        with patch.object(client._session, "get", side_effect=[rate_limit_resp, success_resp]):
            with patch("graph_client.time.sleep") as mock_sleep:
                result = client.get_security_alerts()

        self.assertEqual(len(result), 1)
        mock_sleep.assert_called_once_with(1)


class TestGetUserContext(unittest.TestCase):

    def _make_client(self):
        return GraphSecurityClient(make_mock_auth())

    def test_returns_user_profile(self):
        """Retourne le profil utilisateur depuis Entra ID."""
        user = {
            "id": "u1",
            "displayName": "Jean Martin",
            "department": "IT",
            "accountEnabled": True,
        }
        client = self._make_client()
        with patch.object(client._session, "get", return_value=make_http_response(200, user)):
            result = client.get_user_context("u1")
        self.assertEqual(result["displayName"], "Jean Martin")

    def test_returns_empty_dict_on_404(self):
        """Retourne {} si l'utilisateur n'existe pas (compte supprimé)."""
        client = self._make_client()
        with patch.object(client, "_get", side_effect=GraphAPIError(404, "NotFound", "User not found")):
            result = client.get_user_context("nonexistent-user")
        self.assertEqual(result, {})


class TestGetSigninLogs(unittest.TestCase):

    def _make_client(self):
        return GraphSecurityClient(make_mock_auth())

    def test_returns_signin_list(self):
        """Retourne les logs de connexion."""
        logs = [{"id": "s1", "status": {"errorCode": 0}}]
        client = self._make_client()
        with patch.object(client._session, "get", return_value=make_http_response(200, {"value": logs})):
            result = client.get_signin_logs("user-1")
        self.assertEqual(len(result), 1)

    def test_returns_empty_list_on_403(self):
        """Retourne [] si Azure AD Premium manque (403 sur auditLogs)."""
        client = self._make_client()
        with patch.object(client, "_get", side_effect=GraphAPIError(403, "Forbidden", "No license")):
            result = client.get_signin_logs("user-1")
        self.assertEqual(result, [])

    def test_filter_includes_user_id(self):
        """Le $filter de la requête contient bien l'userId."""
        client = self._make_client()
        with patch.object(client._session, "get", return_value=make_http_response(200, {"value": []})) as mock_get:
            client.get_signin_logs("specific-user-id")
        call_params = mock_get.call_args[1]["params"]
        self.assertIn("specific-user-id", call_params["$filter"])


if __name__ == "__main__":
    unittest.main()
