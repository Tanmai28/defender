"""Google Cloud Vertex AI: signing in with a service-account key file, and where each model is served. `llm.py` makes the calls.

`VERTEX_KEY_FILE` in `.env` is the path of the key file. The file is read here and nowhere else; its contents are never printed, stored or
sent. It signs a short request for a token on this computer, and only that token, which lasts an hour, goes to Google.

The signature (RS256) is made with Python's own integers, so no further package is needed, and is checked with the public key before use.
"""

import base64
import hashlib
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

TOKEN_URL = "https://oauth2.googleapis.com/token"
SCOPE = "https://www.googleapis.com/auth/cloud-platform"
SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")  # names the hash inside an RS256 signature
EARLY = 300  # seconds before its end at which a token is replaced


def address(model: str) -> tuple[str, str]:
    """The name Vertex expects and the region that serves it. Names as Google's own SDK takes them are understood too."""
    parts = model.split("/")
    if parts[0] == "publishers" and len(parts) == 4:  # publishers/zai-org/models/glm-5.2-maas
        model = f"{parts[1]}/{parts[3]}"
    if model.startswith("gemini"):
        model = f"google/{model}"
    model = model.removeprefix("anthropic/")
    return model, "us-east5" if model.startswith("claude") else "us-central1" if model.startswith("openai/") else "global"


def endpoint(project: str, region: str) -> str:
    """The OpenAI-style address of a region."""
    host = "aiplatform.googleapis.com" if region == "global" else f"{region}-aiplatform.googleapis.com"
    return f"https://{host}/v1/projects/{project}/locations/{region}/endpoints/openapi"


def _b64(raw: bytes) -> bytes:
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def _inside(der: bytes, at: int) -> tuple[int, int]:
    """Where the content of the DER element at `at` begins and ends."""
    size, at = der[at + 1], at + 2
    if size & 0x80:
        count = size & 0x7F
        size, at = int.from_bytes(der[at:at + count], "big"), at + count
    return at, at + size


def _rsa(pem: str) -> tuple[int, int, int]:
    """Modulus, public and private exponent of a PKCS#8 key, the form Google gives."""
    der = base64.b64decode("".join(line for line in pem.splitlines() if "-----" not in line))
    at = _inside(der, 0)[0]
    for _ in range(2):  # the version and the algorithm
        at = _inside(der, at)[1]
    at = _inside(der, _inside(der, at)[0])[0]
    numbers = []
    for _ in range(4):
        start, at = _inside(der, at)
        numbers.append(int.from_bytes(der[start:at], "big"))
    return numbers[1], numbers[2], numbers[3]


def sign(text: bytes, pem: str) -> bytes:
    n, e, d = _rsa(pem)
    size, digest = (n.bit_length() + 7) // 8, SHA256 + hashlib.sha256(text).digest()
    padded = int.from_bytes(b"\x00\x01" + b"\xff" * (size - len(digest) - 3) + b"\x00" + digest, "big")
    signature = pow(padded, d, n)
    if pow(signature, e, n) != padded:
        raise ValueError("the signature does not match the key")
    return signature.to_bytes(size, "big")


class VertexSignIn:
    """A token from the key file, kept in memory and replaced before it ends. Every error names the problem, never the key."""

    def __init__(self, file: str):
        try:
            found = json.loads(Path(file).read_text(encoding="utf-8"))
            self.project, self._email, self._pem, self.mark = (found[k] for k in ("project_id", "client_email", "private_key", "private_key_id"))
            _rsa(self._pem)
        except OSError:
            raise SystemExit("VERTEX_KEY_FILE in .env names a file that cannot be read.") from None
        except (ValueError, KeyError, TypeError, IndexError):  # the text may hold the key, so it is never repeated
            raise SystemExit("VERTEX_KEY_FILE in .env is not a Google service-account key file.") from None
        self._lock, self._token, self._until = threading.Lock(), "", 0.0

    def __call__(self) -> str:
        with self._lock:
            if time.time() < self._until - EARLY:
                return self._token
            now = int(time.time())
            claims = {"iss": self._email, "scope": SCOPE, "aud": TOKEN_URL, "iat": now, "exp": now + 3600}  # always Google's address, whatever the file says
            text = _b64(b'{"alg":"RS256","typ":"JWT"}') + b"." + _b64(json.dumps(claims).encode())
            reply = self._send({"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": (text + b"." + _b64(sign(text, self._pem))).decode()})
            self._token, self._until = reply["access_token"], now + float(reply.get("expires_in", 3600))
            return self._token

    @staticmethod
    def _send(form: dict[str, str]) -> dict[str, Any]:
        try:
            with urllib.request.urlopen(urllib.request.Request(TOKEN_URL, urllib.parse.urlencode(form).encode()), timeout=30) as reply:
                return json.loads(reply.read(100_000))
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"Google refused the sign-in (HTTP {e.code}). Is the service account's key still valid, and this computer's clock right?") from None
        except (OSError, ValueError) as e:
            raise RuntimeError(f"Google's sign-in could not be reached ({type(e).__name__}).") from None
