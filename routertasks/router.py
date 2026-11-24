"""Authenticated session layer for the TP-Link Archer GX90 web API.

The login envelope (3-step RSA/AES), request signing and response
decryption are ported from the live-verified recon helper
``.recon/gx90.py`` (see ``docs/router_api.md``): a 1024-bit RSA key
encrypts the password and 53-char-chunked sign strings, a random 16-digit
ASCII AES key/iv encrypts bodies, and sign = RSA of ``h=md5("admin"+pwd)&s=<seq+len(data)>``.
Reads use the verified plain-GET shortcut (cookie + ``;stok=`` only);
mutations use the encrypted ``sign``/``data`` POST envelope.
"""
from __future__ import annotations

import base64
import hashlib
import json
import random
import warnings

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import requests
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA

DEFAULT_HOST = "192.168.0.99"
DEFAULT_TIMEOUT = 10


class RouterError(Exception):
    """Base class for all router operation failures."""


class RouterConnectionError(RouterError):
    """The router was unreachable (connection error or timeout)."""


class RouterLoginError(RouterError):
    """Authentication failed (wrong password or lockout)."""


class RouterSessionTimeout(RouterError):
    """The router reported the session expired (errorcode "timeout")."""


class RouterResponseError(RouterError):
    """The router returned an unexpected or unsuccessful payload."""


def _pkcs7_pad(b: bytes) -> bytes:
    pad = 16 - len(b) % 16
    return b + bytes([pad]) * pad


def _rand_digits(n: int) -> str:
    return "".join(random.choice("0123456789") for _ in range(n))


def _aes_encrypt_b64(key: str, iv: str, plaintext: str) -> str:
    c = AES.new(key.encode(), AES.MODE_CBC, iv.encode())
    return base64.b64encode(c.encrypt(_pkcs7_pad(plaintext.encode()))).decode()


def _aes_decrypt_b64(key: str, iv: str, b64data: str) -> str:
    c = AES.new(key.encode(), AES.MODE_CBC, iv.encode())
    pt = c.decrypt(base64.b64decode(b64data))
    return pt[:-pt[-1]].decode()


def _rsa_hex(nn_hex: str, ee_hex: str, plaintext: str) -> str:
    key = RSA.construct((int(nn_hex, 16), int(ee_hex, 16)))
    ct = PKCS1_v1_5.new(key).encrypt(plaintext.encode())
    return ct.hex().upper().rjust(len(nn_hex), "0")


def _rsa_hex_chunks(nn_hex: str, ee_hex: str, plaintext: str, chunk: int = 53) -> str:
    return "".join(_rsa_hex(nn_hex, ee_hex, plaintext[i:i + chunk])
                   for i in range(0, len(plaintext), chunk))


class Gx90Session:
    """One logged-in session against an Archer GX90.

    Use as a context manager to auto-login and close::

        with Gx90Session(host, password) as session:
            ...

    The router allows only one active session; a new login invalidates
    any previous stok, so keep exactly one session alive at a time.
    """

    def __init__(self, host: str = DEFAULT_HOST, password: str = None,
                 username: str = "admin", timeout: int = DEFAULT_TIMEOUT):
        if not host:
            raise ValueError("host must not be empty")
        if not password:
            raise ValueError("password must not be empty")
        if host.startswith(("http://", "https://")):
            self.base = host
        else:
            self.base = "http://" + host
        self.password = password
        self.username = username
        self.timeout = timeout
        self.stok = None
        self._http = requests.Session()
        self._http.headers.update({
            "User-Agent": "Mozilla/5.0",
            "Referer": self.base + "/webpages/index.html",
        })

    def __enter__(self) -> "Gx90Session":
        self.login()
        return self

    def __exit__(self, *exc) -> bool:
        self.close()
        return False

    def close(self) -> None:
        self._http.close()

    # ---- transport plumbing -------------------------------------------

    def _request(self, method: str, url: str, **kwargs) -> requests.Response:
        try:
            return self._http.request(method, url, timeout=self.timeout, **kwargs)
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as exc:
            raise RouterConnectionError(
                f"cannot reach router at {self.base} "
                f"({type(exc).__name__}: {exc})"
            ) from exc

    def _decode_response(self, resp: requests.Response, context: str):
        if resp.status_code != 200:
            raise RouterResponseError(
                f"router returned HTTP {resp.status_code} during {context} "
                "(bad sign/data or stale session)"
            )
        try:
            outer = resp.json()
        except ValueError as exc:
            raise RouterResponseError(
                f"router returned a non-JSON response during {context}"
            ) from exc
        blob = outer.get("data")
        if not isinstance(blob, str) or not blob:
            raise RouterResponseError(
                f"router returned an empty session payload during {context} "
                "(sysauth cookie rejected)"
            )
        try:
            payload = json.loads(_aes_decrypt_b64(self._aes_key, self._aes_iv, blob))
        except Exception as exc:
            raise RouterResponseError(f"could not decrypt router response during {context}") from exc
        if isinstance(payload, dict) and payload.get("success") is False:
            err = payload.get("errorcode")
            if err == "timeout":
                raise RouterSessionTimeout(
                    f"router session expired during {context}; start a new session"
                )
            raise RouterResponseError(
                f"router returned an error during {context}: {payload}"
            )
        return payload

    def _require_login(self) -> None:
        if self.stok is None:
            raise RouterError("not logged in; call login() or use a context manager")

    # ---- login ----------------------------------------------------------

    def login(self) -> str:
        # 1) RSA key used only to encrypt the password.
        r = self._request("POST", self.base + "/cgi-bin/luci/login?form=keys",
                          data={"operation": "read"})
        try:
            nn_pwd, ee_pwd = r.json()["data"]["password"]
        except (ValueError, KeyError, TypeError) as exc:
            raise RouterResponseError(
                f"unexpected response from login?form=keys (HTTP {r.status_code})"
            ) from exc
        enc_password = _rsa_hex(nn_pwd, ee_pwd, self.password)

        # 2) RSA key + seq used for request signing.
        r = self._request("POST", self.base + "/cgi-bin/luci/login?form=auth",
                          data={"operation": "read"})
        try:
            auth = r.json()["data"]
            nn, ee, seq = auth["key"][0], auth["key"][1], int(auth["seq"])
        except (ValueError, KeyError, TypeError) as exc:
            raise RouterResponseError(
                f"unexpected response from login?form=auth (HTTP {r.status_code})"
            ) from exc

        # 3) session AES key/iv + password hash (md5("admin"+password)).
        self._aes_key = _rand_digits(16)
        self._aes_iv = _rand_digits(16)
        pwd_hash = hashlib.md5((self.username + self.password).encode()).hexdigest()

        # 4) encrypted login.
        data_plain = "operation=login&password=" + enc_password
        data_enc = _aes_encrypt_b64(self._aes_key, self._aes_iv, data_plain)
        sign_plain = f"k={self._aes_key}&i={self._aes_iv}&h={pwd_hash}&s={seq + len(data_enc)}"
        sign = _rsa_hex_chunks(nn, ee, sign_plain)
        r = self._request("POST", self.base + "/cgi-bin/luci/login?form=login",
                          data={"sign": sign, "data": data_enc})
        try:
            outer = json.loads(_aes_decrypt_b64(self._aes_key, self._aes_iv, r.json()["data"]))
        except Exception as exc:
            raise RouterLoginError(
                f"could not parse the login response (HTTP {r.status_code})"
            ) from exc
        if not outer.get("success"):
            detail = outer.get("data")
            msg = "login failed"
            if isinstance(detail, dict):
                if "errorcode" in detail:
                    msg += f" [errorcode={detail['errorcode']}]"
                if "failureCount" in detail:
                    msg += (f" (failed attempts: {detail['failureCount']}, "
                            f"attempts allowed: {detail.get('attemptsAllowed')})")
            raise RouterLoginError(msg + " -- check ROUTER_PASSWORD")
        self.stok = outer["data"]["stok"]
        self._nn, self._ee, self._seq = nn, ee, seq
        self._pwd_hash = pwd_hash
        return self.stok

    # ---- request wrappers -----------------------------------------------

    def get(self, path: str, **params):
        """Read-only request via the verified GET shortcut (cookie + stok)."""
        self._require_login()
        url = f"{self.base}/cgi-bin/luci/;stok={self.stok}{path}"
        return self._decode_response(self._request("GET", url, params=params), f"GET {path}")

    def post(self, path: str, fields: dict = None, plain_body: str = None):
        """Authenticated POST with the encrypted sign/data envelope."""
        self._require_login()
        body = plain_body if plain_body is not None else "&".join(
            f"{k}={requests.utils.quote(str(v), safe='~')}" for k, v in (fields or {}).items())
        data_enc = _aes_encrypt_b64(self._aes_key, self._aes_iv, body)
        sign_plain = f"h={self._pwd_hash}&s={self._seq + len(data_enc)}"
        sign = _rsa_hex_chunks(self._nn, self._ee, sign_plain)
        url = f"{self.base}/cgi-bin/luci/;stok={self.stok}{path}"
        resp = self._request("POST", url, data={"sign": sign, "data": data_enc})
        return self._decode_response(resp, f"POST {path}")

    # ---- endpoints -------------------------------------------------------

    def client_status(self) -> dict:
        """Clients grouped by network section (status page data)."""
        return self.get("/admin/status?form=client_status", operation="load")

    def online_devices(self) -> dict:
        """Every connected device with connection metadata (black_devices)."""
        return self.get("/admin/access_control?form=black_devices", operation="load")

    def access_control_enable(self) -> dict:
        return self.get("/admin/access_control?form=enable", operation="read")

    def access_control_mode(self) -> dict:
        return self.get("/admin/access_control?form=mode", operation="read")

    def black_list(self) -> dict:
        return self.get("/admin/access_control?form=black_list", operation="load")

    def set_access_control_enable(self, on: bool = True) -> dict:
        return self.post("/admin/access_control?form=enable",
                         {"operation": "write", "enable": "on" if on else "off"})

    def set_access_control_mode(self, mode: str = "black") -> dict:
        return self.post("/admin/access_control?form=mode",
                         {"operation": "write", "access_mode": mode})

    def add_blacklist_entry(self, name: str, mac: str) -> dict:
        new = json.dumps({"name": name, "mac": mac}, separators=(",", ":"))
        return self.post("/admin/access_control?form=black_list",
                         {"operation": "insert", "key": "add", "old": "add",
                          "index": 0, "new": new})

    def remove_blacklist_entry(self, key: str, index: int) -> dict:
        return self.post("/admin/access_control?form=black_list",
                         {"operation": "remove", "key": key, "index": index})

    def syslog(self) -> dict:
        return self.get("/admin/syslog?form=log", operation="load")

    def reboot(self) -> dict:
        return self.post("/admin/system?form=reboot", {"operation": "reboot"})
