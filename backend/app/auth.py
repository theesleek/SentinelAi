from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import os
from typing import Annotated, Any
from urllib.parse import urlparse

import jwt
from fastapi import Depends, Header, HTTPException, status
from jwt import PyJWKClient
from jwt.exceptions import PyJWKClientConnectionError, PyJWKClientError, PyJWTError


@dataclass(frozen=True)
class Auth0Settings:
    domain: str
    issuer: str
    audience: str


@dataclass(frozen=True)
class AuthenticatedUser:
    subject: str
    permissions: frozenset[str]
    issuer: str = ""


def get_auth0_settings() -> Auth0Settings:
    raw_domain = os.getenv("AUTH0_DOMAIN", "").strip()
    audience = os.getenv("AUTH0_AUDIENCE", "").strip()
    if not raw_domain or not audience:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is not configured.",
        )
    if audience != audience.strip() or any(character.isspace() for character in audience):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication configuration is invalid.",
        )

    try:
        parsed = urlparse(
            raw_domain if "://" in raw_domain else f"https://{raw_domain}"
        )
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication configuration is invalid.",
        ) from exc
    if (
        parsed.scheme != "https"
        or not hostname
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or parsed.username
        or parsed.password
    ):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication configuration is invalid.",
        )

    domain = hostname
    if port:
        domain = f"{domain}:{port}"
    return Auth0Settings(
        domain=domain,
        issuer=f"https://{domain}/",
        audience=audience,
    )


@lru_cache(maxsize=8)
def get_jwks_client(issuer: str) -> PyJWKClient:
    return PyJWKClient(
        f"{issuer}.well-known/jwks.json",
        cache_jwk_set=True,
        lifespan=300,
        timeout=5,
    )


def verify_access_token(token: str) -> dict[str, Any]:
    settings = get_auth0_settings()
    try:
        signing_key = get_jwks_client(settings.issuer).get_signing_key_from_jwt(token)
    except PyJWKClientConnectionError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Identity provider is temporarily unavailable.",
        ) from exc
    except PyJWKClientError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid access token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    try:
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=settings.audience,
            issuer=settings.issuer,
            options={"require": ["exp", "iat", "sub"]},
        )
    except PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid access token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if not isinstance(claims.get("sub"), str) or not claims["sub"].strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid access token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return claims


def get_current_user(
    authorization: Annotated[str | None, Header()] = None,
) -> AuthenticatedUser:
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer access token is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    scheme, separator, token = authorization.partition(" ")
    if not separator or scheme.casefold() != "bearer" or not token.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer access token is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    claims = verify_access_token(token.strip())
    settings = get_auth0_settings()
    raw_permissions = claims.get("permissions", [])
    permissions = (
        {permission for permission in raw_permissions if isinstance(permission, str)}
        if isinstance(raw_permissions, list)
        else set()
    )
    raw_scope = claims.get("scope", "")
    if isinstance(raw_scope, str):
        permissions.update(raw_scope.split())

    subject = claims["sub"]
    environment = os.getenv("SENTINEL_ENV", "development").strip().lower()
    isolation_mode = os.getenv("SENTINEL_DATA_ISOLATION_MODE", "single_operator").strip().lower()
    configured_operator = os.getenv("SENTINEL_OPERATOR_SUBJECT", "").strip()
    if environment in {"staging", "production"} and isolation_mode == "single_operator" and not configured_operator:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Single-operator authentication scope is not configured.",
        )
    if isolation_mode == "single_operator" and configured_operator and subject != configured_operator:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is not authorized for this deployment.",
        )

    return AuthenticatedUser(
        subject=subject,
        permissions=frozenset(permissions),
        issuer=settings.issuer,
    )


def require_permission(permission: str):
    def authorize(
        user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    ) -> AuthenticatedUser:
        if permission not in user.permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions.",
            )
        return user

    return authorize
