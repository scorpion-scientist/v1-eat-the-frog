import hashlib
import os
import secrets

import jwt
from fastapi import HTTPException


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class Identity:
    def __init__(self):
        self.issuer = os.getenv("FOCUS_OIDC_ISSUER")
        self.audience = os.getenv("FOCUS_OIDC_AUDIENCE")
        jwks_url = os.getenv("FOCUS_OIDC_JWKS_URL")
        self.dev_token = os.getenv("FOCUS_DEV_ACCOUNT_TOKEN")
        if any((self.issuer, self.audience, jwks_url)):
            if not (self.issuer and self.audience and jwks_url):
                raise RuntimeError("Configure the OIDC issuer, audience and JWKS URL together")
            if not self.issuer.startswith("https://") or not jwks_url.startswith("https://"):
                raise RuntimeError("OIDC issuer and JWKS endpoints must use HTTPS")
            self.jwks = jwt.PyJWKClient(jwks_url, timeout=5)
        else:
            self.jwks = None
        if self.dev_token and (self.jwks or len(self.dev_token) < 32):
            raise RuntimeError("The local development token requires at least 32 characters and no OIDC")

    def subject(self, token: str) -> str:
        if self.dev_token and secrets.compare_digest(digest(token), digest(self.dev_token)):
            return "local-development"
        if self.jwks:
            try:
                key = self.jwks.get_signing_key_from_jwt(token)
                claims = jwt.decode(
                    token, key.key, algorithms=["RS256"], issuer=self.issuer,
                    audience=self.audience, options={"require": ["sub", "exp", "iat"]},
                )
                subject = claims["sub"]
                if subject and len(subject) <= 512:
                    return subject
            except jwt.PyJWTError:
                pass
        raise HTTPException(401, "Invalid account credential", headers={"WWW-Authenticate": "Bearer"})
