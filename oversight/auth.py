import base64
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

ALLOWED_SYMMETRIC_ALGS = frozenset({"HS256"})
ALLOWED_ASYMMETRIC_ALGS = frozenset({"RS256", "ES256"})
MAX_CLOCK_SKEW_SECONDS = 30


class JWTAuthError(Exception):
    """Raised when a JWT fails signature, algorithm, expiry, or claim validation."""


@dataclass(frozen=True)
class AuthenticatedClaims:
    role: str  # "provider" | "reviewer" | "metrics"
    subject: str
    scope_id: Optional[str] = None
    scopes: Tuple[str, ...] = ()
    reviewer_id: Optional[str] = None


def _b64u_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def create_hs256_jwt(claims: Dict[str, Any], secret: str) -> str:
    """Create an HS256 JWT (primarily for testing and local HMAC setups)."""
    if len(secret) < 32:
        raise ValueError("JWT secret must be at least 32 characters.")
    header = {"alg": "HS256", "typ": "JWT"}
    header_b64 = _b64u_encode(
        json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    payload_b64 = _b64u_encode(
        json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64u_encode(sig)}"


class JWTAuthenticator:
    """Validates JWT bearer tokens with strict algorithm pinning and RBAC claims.

    Supports HS256 natively using stdlib HMAC, and RS256/ES256 via JWKS when
    PyJWT[crypto] is installed. Rejects 'alg: none', missing exp, and algorithm
    confusion unconditionally.
    """

    def __init__(
        self,
        issuer: str,
        audience: str,
        hs256_secret: Optional[str] = None,
        jwks_url: Optional[str] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        if not issuer or not audience:
            raise ValueError("JWT issuer and audience are required.")
        if bool(hs256_secret) == bool(jwks_url):
            raise ValueError("Configure exactly one of hs256_secret or jwks_url.")
        if hs256_secret and len(hs256_secret) < 32:
            raise ValueError("JWT hs256_secret must be at least 32 characters.")
        if jwks_url and not jwks_url.lower().startswith("https://"):
            raise ValueError("JWKS URL must use HTTPS.")

        self.issuer = issuer
        self.audience = audience
        self._hs256_secret = hs256_secret
        self._jwks_url = jwks_url
        self._clock = clock or time.time
        self._jwks_client = None

        if jwks_url:
            try:
                import jwt  # type: ignore
                from jwt import PyJWKClient  # type: ignore
            except ImportError as exc:
                raise RuntimeError(
                    "Install optional extra 'security-oversight-agent[jwt]' "
                    "to use RS256/ES256 JWKS authentication."
                ) from exc
            self._pyjwt = jwt
            self._jwks_client = PyJWKClient(jwks_url)

    @classmethod
    def from_env(cls) -> Optional["JWTAuthenticator"]:
        issuer = os.getenv("SECURITY_OVERSIGHT_JWT_ISSUER", "").strip()
        audience = os.getenv("SECURITY_OVERSIGHT_JWT_AUDIENCE", "").strip()
        hs256_secret = os.getenv("SECURITY_OVERSIGHT_JWT_SECRET", "").strip() or None
        jwks_url = os.getenv("SECURITY_OVERSIGHT_JWKS_URL", "").strip() or None
        if not (issuer or audience or hs256_secret or jwks_url):
            return None
        return cls(
            issuer=issuer,
            audience=audience,
            hs256_secret=hs256_secret,
            jwks_url=jwks_url,
        )

    def _verify_hs256(self, token: str) -> Dict[str, Any]:
        parts = token.split(".")
        if len(parts) != 3 or not all(parts):
            raise JWTAuthError("Malformed JWT.")
        try:
            header = json.loads(_b64u_decode(parts[0]).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise JWTAuthError("Invalid JWT header.") from exc
        if not isinstance(header, dict):
            raise JWTAuthError("Invalid JWT header.")
        alg = header.get("alg")
        if alg not in ALLOWED_SYMMETRIC_ALGS:
            raise JWTAuthError("Unsupported or disallowed JWT algorithm.")

        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        assert self._hs256_secret is not None
        expected_sig = hmac.new(
            self._hs256_secret.encode("utf-8"), signing_input, hashlib.sha256
        ).digest()
        try:
            presented_sig = _b64u_decode(parts[2])
        except ValueError as exc:
            raise JWTAuthError("Invalid JWT signature encoding.") from exc
        if not hmac.compare_digest(presented_sig, expected_sig):
            raise JWTAuthError("Invalid JWT signature.")

        try:
            payload = json.loads(_b64u_decode(parts[1]).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise JWTAuthError("Invalid JWT payload.") from exc
        if not isinstance(payload, dict):
            raise JWTAuthError("Invalid JWT payload.")
        return payload

    def _verify_jwks(self, token: str) -> Dict[str, Any]:
        try:
            header = self._pyjwt.get_unverified_header(token)
        except Exception as exc:
            raise JWTAuthError("Invalid JWT header.") from exc
        if header.get("alg") not in ALLOWED_ASYMMETRIC_ALGS:
            raise JWTAuthError("Unsupported or disallowed JWT algorithm.")
        try:
            signing_key = self._jwks_client.get_signing_key_from_jwt(token)
            payload = self._pyjwt.decode(
                token,
                signing_key.key,
                algorithms=list(ALLOWED_ASYMMETRIC_ALGS),
                audience=self.audience,
                issuer=self.issuer,
                leeway=MAX_CLOCK_SKEW_SECONDS,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except Exception as exc:
            raise JWTAuthError("JWT verification failed.") from exc
        if not isinstance(payload, dict):
            raise JWTAuthError("Invalid JWT payload.")
        return payload

    def _validate_standard_claims(self, payload: Dict[str, Any]) -> None:
        now = self._clock()
        if payload.get("iss") != self.issuer:
            raise JWTAuthError("Invalid JWT issuer.")

        aud = payload.get("aud")
        if isinstance(aud, str):
            aud_ok = aud == self.audience
        elif isinstance(aud, list):
            aud_ok = self.audience in aud
        else:
            aud_ok = False
        if not aud_ok:
            raise JWTAuthError("Invalid JWT audience.")

        exp = payload.get("exp")
        if not isinstance(exp, (int, float)) or exp <= now - MAX_CLOCK_SKEW_SECONDS:
            raise JWTAuthError("JWT has expired.")

        nbf = payload.get("nbf")
        if nbf is not None and (
            not isinstance(nbf, (int, float)) or nbf > now + MAX_CLOCK_SKEW_SECONDS
        ):
            raise JWTAuthError("JWT is not yet valid.")

        sub = payload.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            raise JWTAuthError("JWT missing subject.")

    def verify(self, token: str) -> AuthenticatedClaims:
        if not token or len(token) > 8192:
            raise JWTAuthError("Invalid JWT length.")
        payload = (
            self._verify_hs256(token)
            if self._hs256_secret is not None
            else self._verify_jwks(token)
        )
        self._validate_standard_claims(payload)

        role = payload.get("role")
        sub = payload["sub"].strip()
        if role == "provider":
            scope_id = payload.get("scope_id")
            if not isinstance(scope_id, str) or not scope_id.strip():
                raise JWTAuthError("Provider JWT missing scope_id.")
            return AuthenticatedClaims(
                role="provider",
                subject=sub,
                scope_id=scope_id.strip(),
            )
        if role == "reviewer":
            scopes: Any = payload.get("scopes")
            if (
                not isinstance(scopes, list)
                or not scopes
                or not all(isinstance(s, str) and s.strip() for s in scopes)
            ):
                raise JWTAuthError("Reviewer JWT missing scopes list.")
            reviewer_id = payload.get("reviewer_id") or sub
            if not isinstance(reviewer_id, str) or not reviewer_id.strip():
                raise JWTAuthError("Reviewer JWT invalid reviewer_id.")
            return AuthenticatedClaims(
                role="reviewer",
                subject=sub,
                scopes=tuple(s.strip() for s in scopes),
                reviewer_id=reviewer_id.strip(),
            )
        if role == "metrics":
            return AuthenticatedClaims(role="metrics", subject=sub)
        raise JWTAuthError("JWT contains unrecognized or missing role.")
