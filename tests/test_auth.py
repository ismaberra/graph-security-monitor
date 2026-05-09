"""
test_auth.py — Tests unitaires pour le module d'authentification OAuth2.

Stratégie de test :
    - On mocke requests.post pour ne jamais faire de vrais appels réseau
    - On vérifie que le token est bien mis en cache (pas de double appel)
    - On vérifie que les cas d'erreur (401, 400, timeout) lèvent les bonnes exceptions
    - On vérifie le refresh automatique du token expiré

Pourquoi mocker plutôt que d'appeler le vrai Azure AD ?
    1. Rapidité : pas besoin d'attendre un appel réseau
    2. Déterminisme : les tests ne dépendent pas d'un service externe
    3. Isolation : on teste notre code, pas celui de Microsoft
    4. CI/CD : les tests tournent en pipeline sans credentials
"""

import unittest
from unittest.mock import MagicMock, patch

from auth import GraphAuthenticator, AuthenticationError
from config import AzureConfig


def make_config() -> AzureConfig:
    return AzureConfig(
        tenant_id="test-tenant",
        client_id="test-client",
        client_secret="test-secret",
    )


def make_token_response(token: str = "fake-token", expires_in: int = 3600) -> MagicMock:
    """Simule une réponse HTTP 200 OK avec un token Azure."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"access_token": token, "expires_in": expires_in}
    mock_resp.raise_for_status.return_value = None
    return mock_resp


class TestGraphAuthenticator(unittest.TestCase):

    def test_get_token_returns_token(self):
        """Un appel normal retourne bien le token du JSON de réponse."""
        auth = GraphAuthenticator(make_config())
        with patch("auth.requests.post", return_value=make_token_response("my-token")) as mock_post:
            token = auth.get_token()
        self.assertEqual(token, "my-token")
        mock_post.assert_called_once()

    def test_token_is_cached(self):
        """Le token est mis en cache : deux appels consécutifs ne font qu'une seule requête HTTP."""
        auth = GraphAuthenticator(make_config())
        with patch("auth.requests.post", return_value=make_token_response()) as mock_post:
            token1 = auth.get_token()
            token2 = auth.get_token()
        self.assertEqual(token1, token2)
        self.assertEqual(mock_post.call_count, 1)  # une seule requête réseau

    def test_token_refresh_when_expired(self):
        """Si le token est expiré (expires_in=0), un nouveau token est demandé."""
        auth = GraphAuthenticator(make_config())
        with patch("auth.requests.post", return_value=make_token_response(expires_in=0)):
            auth.get_token()

        # Le token_expiry est maintenant dans le passé → doit en redemander un
        with patch("auth.requests.post", return_value=make_token_response("new-token")) as mock_refresh:
            token = auth.get_token()

        self.assertEqual(token, "new-token")
        mock_refresh.assert_called_once()

    def test_raises_on_401(self):
        """Un 401 d'Azure AD lève AuthenticationError avec message clair."""
        auth = GraphAuthenticator(make_config())
        mock_resp = MagicMock()
        mock_resp.status_code = 401
        with patch("auth.requests.post", return_value=mock_resp):
            with self.assertRaises(AuthenticationError) as ctx:
                auth.get_token()
        self.assertIn("401", str(ctx.exception))

    def test_raises_on_400_bad_tenant(self):
        """Un 400 (tenant_id invalide) lève AuthenticationError."""
        auth = GraphAuthenticator(make_config())
        mock_resp = MagicMock()
        mock_resp.status_code = 400
        mock_resp.json.return_value = {
            "error": "invalid_tenant",
            "error_description": "AADSTS90002: Tenant not found.",
        }
        with patch("auth.requests.post", return_value=mock_resp):
            with self.assertRaises(AuthenticationError) as ctx:
                auth.get_token()
        self.assertIn("invalid_tenant", str(ctx.exception))

    def test_raises_on_connection_error(self):
        """Une erreur réseau (connexion impossible) lève AuthenticationError."""
        import requests as req
        auth = GraphAuthenticator(make_config())
        with patch("auth.requests.post", side_effect=req.exceptions.ConnectionError("no route")):
            with self.assertRaises(AuthenticationError) as ctx:
                auth.get_token()
        self.assertIn("Azure AD", str(ctx.exception))

    def test_raises_on_timeout(self):
        """Un timeout lève AuthenticationError."""
        import requests as req
        auth = GraphAuthenticator(make_config())
        with patch("auth.requests.post", side_effect=req.exceptions.Timeout()):
            with self.assertRaises(AuthenticationError) as ctx:
                auth.get_token()
        self.assertIn("Timeout", str(ctx.exception))

    def test_token_url_uses_tenant_id(self):
        """L'URL d'authentification contient bien le tenant_id de la config."""
        config = AzureConfig(tenant_id="my-specific-tenant", client_id="c", client_secret="s")
        auth = GraphAuthenticator(config)
        with patch("auth.requests.post", return_value=make_token_response()) as mock_post:
            auth.get_token()
        called_url = mock_post.call_args[0][0]
        self.assertIn("my-specific-tenant", called_url)

    def test_post_payload_contains_client_credentials(self):
        """Le payload POST contient bien client_id, client_secret, et client_credentials."""
        auth = GraphAuthenticator(make_config())
        with patch("auth.requests.post", return_value=make_token_response()) as mock_post:
            auth.get_token()
        payload = mock_post.call_args[1]["data"]
        self.assertEqual(payload["grant_type"], "client_credentials")
        self.assertEqual(payload["client_id"], "test-client")
        self.assertEqual(payload["client_secret"], "test-secret")


class TestAzureConfig(unittest.TestCase):

    def test_is_configured_false_when_empty(self):
        config = AzureConfig("", "", "")
        self.assertFalse(config.is_configured())

    def test_is_configured_false_with_placeholders(self):
        config = AzureConfig("your-tenant-id-here", "your-client-id-here", "your-client-secret-here")
        self.assertFalse(config.is_configured())

    def test_is_configured_true_with_real_values(self):
        config = AzureConfig("real-tenant", "real-client", "real-secret")
        self.assertTrue(config.is_configured())


if __name__ == "__main__":
    unittest.main()
