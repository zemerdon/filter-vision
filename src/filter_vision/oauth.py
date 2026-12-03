"""Microsoft device authorization with local encrypted token storage.

This module never logs or returns OAuth access/refresh tokens to the browser.
Imported accounts remain inactive for scanning until separately validated.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken


class OAuthError(RuntimeError):
    pass


def _json_post(url: str, fields: dict[str, str], timeout: int = 18) -> dict:
    request = urllib.request.Request(
        url,
        data=urllib.parse.urlencode(fields).encode(),
        headers={"Accept": "application/json", "User-Agent": "FilterVision/1.0"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            blob = response.read(16 * 1024 + 1)
    except urllib.error.HTTPError as error:
        blob = error.read(8192 + 1)
        if len(blob) > 8192:
            raise OAuthError("Microsoft returned an oversized error") from None
        try:
            payload = json.loads(blob)
        except (ValueError, UnicodeError):
            raise OAuthError("Microsoft authorization HTTP error") from None
        if not isinstance(payload, dict):
            raise OAuthError("Unexpected Microsoft error") from None
        return {"_error": str(payload.get("error", "unknown"))[:80]}
    except (OSError, TimeoutError):
        raise OAuthError("Microsoft authorization service could not be reached") from None
    if len(blob) > 16 * 1024:
        raise OAuthError("Oversized Microsoft token response")
    try:
        payload = json.loads(blob)
    except (ValueError, UnicodeError):
        raise OAuthError("Invalid Microsoft response") from None
    if not isinstance(payload, dict):
        raise OAuthError("Invalid Microsoft response")
    return payload


def _config_path() -> Path:
    return Path(os.environ.get("FV_OAUTH_CLIENTS_PATH",
                               "/etc/filter-vision/oauth-clients.json"))


def _client_record(email: str) -> dict:
    """Select an explicitly registered user, or one uniform consumer OAuth app.

    The client ID and scopes are public application settings, NOT transferable
    account credentials. Every account signs in separately with its own PKCE
    flow and passes independent read-only IMAP authentication.
    """
    config = _config_path()
    try:
        if config.is_symlink():
            raise OAuthError("Unsafe Microsoft OAuth client configuration")
        data = json.loads(config.read_bytes())
        if (isinstance(data, dict)
                and any(isinstance(row, dict) and row.get("client_secret")
                        for row in data.values())
                and config.stat().st_mode & 0o007):
            raise OAuthError("Microsoft Web client credentials have unsafe permissions")
    except (OSError, ValueError, TypeError):
        raise OAuthError("Microsoft OAuth client settings unavailable") from None
    if not isinstance(data, dict) or not data:
        raise OAuthError("Microsoft OAuth client settings unavailable")
    if email in data:
        row = data[email]
    elif "__default__" in data:
        # A dedicated future Web app can be configured for NEW accounts
        # without altering original imported public-client registrations.
        row = data["__default__"]
    else:
        profiles = list(data.values())
        keys = ("client_id", "permission_url", "token_url", "oauth2_scope",
                "redirect_uri", "client_secret")
        if (not all(isinstance(profile, dict) for profile in profiles)
                or any(tuple(profile.get(k) for k in keys)
                       != tuple(profiles[0].get(k) for k in keys)
                       for profile in profiles)
                or not isinstance(profiles[0].get("permission_url"), str)
                or not re.fullmatch(
                    r"https://login\.microsoftonline\.com/(?:common|consumers)/oauth2/v2\.0/authorize",
                    profiles[0]["permission_url"])):
            raise OAuthError(
                "A shared Microsoft OAuth application is not configured for this account")
        row = profiles[0]
    if not isinstance(row, dict):
        raise OAuthError("Invalid Microsoft OAuth client settings")
    return row


def client_settings(email: str) -> dict:
    row = _client_record(email)
    if not isinstance(row, dict):
        raise OAuthError("Invalid Microsoft OAuth client settings")
    client = str(row.get("client_id", ""))
    permission = str(row.get("permission_url", ""))
    token = str(row.get("token_url", ""))
    scope = str(row.get("oauth2_scope", ""))
    expected = "https://login.microsoftonline.com/"
    if (not re.fullmatch(r"[a-zA-Z0-9-]{20,80}", client)
            or not permission.startswith(expected)
            or not permission.endswith("/oauth2/v2.0/authorize")
            or not token.startswith(expected)
            or not token.endswith("/oauth2/v2.0/token")
            or "https://outlook.office.com/IMAP.AccessAsUser.All" not in scope.split()
            or "offline_access" not in scope.split()):
        raise OAuthError("Unsupported Microsoft OAuth client configuration")
    return {
        "client_id": client,
        "device_url": permission.removesuffix("/authorize") + "/devicecode",
        "token_url": token,
        "scope": scope,
    }


def _web_client_secret(email: str, client_id: str, redirect: str) -> str:
    """Read confidential Web-app credentials only at the token exchange.

    A server-side HTTPS redirect is a *web* platform, not the currently
    configured native public-client redirect. Never expose the credential to
    browser HTML, the authorization URL, a stored in-memory flow or audit.
    """
    record = _client_record(email)
    secret = record.get("client_secret")
    if (record.get("client_id") != client_id
            or record.get("redirect_uri") != redirect
            or not isinstance(secret, str)
            or not 20 <= len(secret) <= 512
            or not all(33 <= ord(char) <= 126 for char in secret)):
        raise OAuthError(
            "An approved confidential Microsoft Web client credential is required")
    return secret


class TokenVault:
    def __init__(self, data_dir: Path):
        self.directory = Path(data_dir) / "oauth"
        self.directory.mkdir(mode=0o700, exist_ok=True)
        os.chmod(self.directory, 0o700)
        self.key_path = self.directory / "fernet.key"
        if not self.key_path.exists():
            try:
                fd = os.open(self.key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                pass
            else:
                with os.fdopen(fd, "wb") as file:
                    file.write(Fernet.generate_key())
        os.chmod(self.key_path, 0o600)
        self.crypt = Fernet(self.key_path.read_bytes())

    def _path(self, account_id: int) -> Path:
        if not isinstance(account_id, int) or account_id <= 0 or account_id > 10000000:
            raise OAuthError("Invalid account identifier")
        return self.directory / f"{account_id}.token"

    def connected(self, account_id: int) -> bool:
        return self._path(account_id).is_file()

    def save(self, account_id: int, tokens: dict, *,
             auth_type: str = "public", client_id: str | None = None):
        access = tokens.get("access_token")
        refresh = tokens.get("refresh_token")
        if not isinstance(access, str) or len(access) < 50:
            raise OAuthError("Microsoft access token missing")
        if not isinstance(refresh, str) or len(refresh) < 50:
            raise OAuthError("Microsoft refresh token missing")
        ttl = int(tokens.get("expires_in", 0))
        if not 30 <= ttl <= 86400:
            raise OAuthError("Unexpected Microsoft token expiry")
        if auth_type not in ("public", "web"):
            raise OAuthError("Invalid OAuth client type")
        if client_id is not None and not re.fullmatch(
                r"[a-zA-Z0-9-]{20,80}", client_id):
            raise OAuthError("Invalid OAuth client identifier")
        if auth_type == "web" and client_id is None:
            raise OAuthError("Confidential OAuth client identifier required")
        body = {
            "access_token": access,
            "refresh_token": refresh,
            "expires_at": int(time.time()) + ttl,
            "auth_type": auth_type,
        }
        if client_id is not None:
            body["client_id"] = client_id
        target = self._path(account_id)
        tmp = self.directory / (f".{account_id}-{secrets.token_hex(8)}.tmp")
        encrypted = self.crypt.encrypt(json.dumps(body).encode())
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as file:
                file.write(encrypted)
                file.flush()
                os.fsync(file.fileno())
            os.replace(tmp, target)
        finally:
            tmp.unlink(missing_ok=True)

    def load(self, account_id: int) -> dict:
        try:
            data = self._path(account_id).read_bytes()
            return json.loads(self.crypt.decrypt(data))
        except (OSError, ValueError, InvalidToken):
            raise OAuthError("Account authentication needs renewal") from None


def start_device_auth(email: str) -> dict:
    settings = client_settings(email)
    result = _json_post(settings["device_url"], {
        "client_id": settings["client_id"], "scope": settings["scope"],
    })
    if "_error" in result:
        raise OAuthError("Microsoft device authorization unavailable: " + result["_error"])
    code = result.get("device_code")
    user_code = result.get("user_code")
    verify_uri = result.get("verification_uri", "")
    ttl = int(result.get("expires_in", 0))
    interval = max(5, int(result.get("interval", 5)))
    if (not isinstance(code, str) or not 20 <= len(code) <= 4096
            or not isinstance(user_code, str) or not 4 <= len(user_code) <= 40
            or not isinstance(verify_uri, str)
            or urllib.parse.urlsplit(verify_uri).scheme != "https"
            or urllib.parse.urlsplit(verify_uri).hostname not in (
                "microsoft.com", "www.microsoft.com", "login.microsoft.com",
                "login.microsoftonline.com",
            )
            or not 60 <= ttl <= 1800):
        raise OAuthError("Unexpected Microsoft device authorization response")
    return {
        "device_code": code,
        "user_code": user_code,
        "verification_uri": verify_uri,
        "expires_at": int(time.time()) + ttl,
        "interval": interval,
        "last_poll_at": 0,
        "settings": settings,
    }



def start_browser_auth(email: str) -> dict:
    """Start registered Authorization Code + S256 PKCE without guessing redirect URI.

    Existing localhost configurations stay on the proven manual-paste flow.
    A new form_post HTTPS callback is available ONLY if a root-configured
    registered redirect exactly matches FV_OAUTH_HTTPS_CALLBACK_URL.
    """
    settings = client_settings(email)
    redirect = _client_record(email).get("redirect_uri")
    if not isinstance(redirect, str) or len(redirect) > 256:
        raise OAuthError("Invalid configured redirect URI")
    try:
        parsed = urllib.parse.urlsplit(redirect)
        allowed = os.environ.get("FV_OAUTH_HTTPS_CALLBACK_URL", "")
        local = (parsed.scheme in ("http", "https")
                 and parsed.hostname in ("localhost", "127.0.0.1")
                 and not parsed.username and not parsed.password
                 and not parsed.query and not parsed.fragment)
        automatic = bool(
            allowed and redirect == allowed and parsed.scheme == "https"
            and parsed.hostname not in ("localhost", "127.0.0.1")
            and parsed.path == "/oauth/microsoft/callback"
            and parsed.port in (None, 443)
            and not parsed.username and not parsed.password
            and not parsed.query and not parsed.fragment)
    except ValueError:
        raise OAuthError("Invalid Microsoft redirect URI") from None
    if not local and not automatic:
        raise OAuthError(
            "The existing Microsoft redirect is not a local callback or an approved HTTPS callback")
    if automatic:
        # Microsoft treats server-side Web redirects as confidential clients.
        # Public localhost clients do not have web credentials: do not start
        # an OAuth flow that cannot redeem or refresh its authorization code.
        _web_client_secret(email, settings["client_id"], redirect)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).decode("ascii").rstrip("=")
    state = secrets.token_urlsafe(32)
    query = urllib.parse.urlencode({
        "client_id": settings["client_id"],
        "response_type": "code",
        "redirect_uri": redirect,
        "response_mode": "form_post" if automatic else "query",
        "scope": settings["scope"],
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "prompt": "select_account",
        "login_hint": email,
    })
    # The authority/tenant is the same trusted one used by the legacy client.
    authorization_url = settings["device_url"].removesuffix("/devicecode") + "/authorize?" + query
    return {
        "authorization_url": authorization_url,
        "redirect_uri": redirect,
        "token_url": settings["token_url"],
        "client_id": settings["client_id"],
        "state": state,
        "verifier": verifier,
        "expires_at": int(time.time()) + 600,
        "automatic": automatic,
        "oauth_address": email if automatic else None,
    }


def redeem_browser_auth(flow: dict, callback_url: str) -> dict:
    """Redeem only a one-time state-verified code from the configured redirect."""
    if int(time.time()) >= flow["expires_at"]:
        raise OAuthError("Browser sign-in expired; start again")
    if not isinstance(callback_url, str) or not 30 <= len(callback_url) <= 8192:
        raise OAuthError("Paste the complete localhost callback URL from your browser")
    try:
        got = urllib.parse.urlsplit(callback_url.strip())
        expected = urllib.parse.urlsplit(flow["redirect_uri"])
        got_host = (got.scheme, got.hostname, got.port, got.path or "/")
        expected_host = (expected.scheme, expected.hostname, expected.port, expected.path or "/")
    except ValueError:
        raise OAuthError("Invalid callback address") from None
    if got_host != expected_host or got.fragment or got.username or got.password:
        raise OAuthError("Callback address does not match the registered Microsoft redirect")
    try:
        query = urllib.parse.parse_qs(got.query, keep_blank_values=True, strict_parsing=True)
    except ValueError:
        raise OAuthError("Invalid Microsoft callback parameters") from None
    if any(len(vals) != 1 for vals in query.values()):
        raise OAuthError("Unexpected repeated Microsoft callback parameter")
    if "error" in query:
        code = query["error"][0]
        if not re.fullmatch(r"[a-zA-Z_]{3,80}", code):
            code = "unknown"
        raise OAuthError("Microsoft denied browser authorization: " + code)
    returned_state = query.get("state", [""])[0]
    if (not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", returned_state)
            or not hmac.compare_digest(returned_state, flow["state"])):
        raise OAuthError("Authorization state mismatch: do not reuse this callback")
    code = query.get("code", [""])[0]
    if not 20 <= len(code) <= 4096:
        raise OAuthError("Microsoft did not return a valid authorization code")
    parameters = {
        "grant_type": "authorization_code",
        "client_id": flow["client_id"],
        "code": code,
        "redirect_uri": flow["redirect_uri"],
        "code_verifier": flow["verifier"],
    }
    if flow.get("automatic"):
        address = flow.get("oauth_address")
        if not isinstance(address, str):
            raise OAuthError("OAuth Web registration lost; start again")
        parameters["client_secret"] = _web_client_secret(
            address, flow["client_id"], flow["redirect_uri"])
    response = _json_post(flow["token_url"], parameters)
    if "_error" in response:
        raise OAuthError("Microsoft could not redeem the browser authorization: "
                         + response["_error"])
    if not response.get("refresh_token"):
        raise OAuthError("Microsoft did not return a refresh token")
    return response

def poll_device_auth(flow: dict) -> dict:
    now = int(time.time())
    if now >= flow["expires_at"]:
        raise OAuthError("Microsoft authorization expired. Start again.")
    if now < flow["last_poll_at"] + flow["interval"]:
        return {"pending": True, "detail": "Wait before checking again"}
    flow["last_poll_at"] = now
    settings = flow["settings"]
    result = _json_post(settings["token_url"], {
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
        "client_id": settings["client_id"],
        "device_code": flow["device_code"],
    })
    error = result.get("_error")
    if error == "authorization_pending":
        return {"pending": True, "detail": "Waiting for Microsoft approval"}
    if error == "slow_down":
        flow["interval"] += 5
        return {"pending": True, "detail": "Microsoft requested a slower retry"}
    if error in {"expired_token", "authorization_declined", "bad_verification_code"}:
        raise OAuthError("Authorization expired or declined. Start again.")
    if error:
        raise OAuthError("Microsoft authorization unsuccessful: " + error)
    if not result.get("refresh_token"):
        raise OAuthError("Microsoft did not return an offline refresh token")
    return {"pending": False, "tokens": result}


def access_token_for(account_id: int, email: str, vault: TokenVault) -> str:
    """Return a current IMAP token, refreshing and rotating it if required."""
    import fcntl

    lockfile = vault.directory / f"{account_id}.lock"
    with open(lockfile, "a+b") as guard:
        os.chmod(lockfile, 0o600)
        fcntl.flock(guard.fileno(), fcntl.LOCK_EX)
        current = vault.load(account_id)
        if current.get("expires_at", 0) > int(time.time()) + 180:
            return current["access_token"]
        settings = client_settings(email)
        if (current.get("client_id")
                and current["client_id"] != settings["client_id"]):
            raise OAuthError("Microsoft OAuth client changed; reauthorize this account")
        parameters = {
            "grant_type": "refresh_token",
            "client_id": settings["client_id"],
            "refresh_token": current["refresh_token"],
            "scope": settings["scope"],
        }
        auth_type = current.get("auth_type", "public")
        if auth_type == "web":
            record = _client_record(email)
            parameters["client_secret"] = _web_client_secret(
                email, settings["client_id"], record.get("redirect_uri", ""))
        elif auth_type != "public":
            raise OAuthError("Unsupported OAuth token mode")
        response = _json_post(settings["token_url"], parameters)
        if "_error" in response:
            raise OAuthError("Microsoft refresh failed; reauthorize this account")
        if "refresh_token" not in response:
            response["refresh_token"] = current["refresh_token"]
        vault.save(account_id, response, auth_type=auth_type,
                   client_id=settings["client_id"])
        return response["access_token"]


def verify_imap_auth(email: str, access_token: str) -> None:
    """Validate credentials against Microsoft IMAP without selecting a folder."""
    import imaplib
    connection = None
    try:
        connection = imaplib.IMAP4_SSL(
            "outlook.office365.com", 993, ssl_context=ssl.create_default_context(),
            timeout=20,
        )
        payload = f"user={email}\x01auth=Bearer {access_token}\x01\x01".encode()
        kind, _ = connection.authenticate("XOAUTH2", lambda _: payload)
        if kind != "OK":
            raise OAuthError("Microsoft IMAP did not authenticate the selected account")
    except (imaplib.IMAP4.error, OSError, TimeoutError):
        raise OAuthError("Microsoft IMAP authentication failed for this account") from None
    finally:
        if connection is not None:
            try:
                connection.logout()
            except Exception:
                pass
