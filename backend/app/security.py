"""Authentification par jeton porteur (Authorization: Bearer ...).

- Jeton `ingest` : lié à UN projet. Le projet d'un scan est celui du jeton, jamais
  une valeur du rapport : un dépôt compromis ne peut pas écrire dans un autre.
- Jeton `read` : lecture de tous les projets, pour le tableau de bord.

Les jetons sont aléatoires (256 bits) ; la base n'en garde que l'empreinte SHA-256.
Un hachage lent (bcrypt, argon2) n'apporte rien pour un secret de cette entropie.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_session
from .models import ApiToken, Scope, utcnow

TOKEN_PREFIX = "dso_"  # noqa: S105 (préfixe public, pas un secret)
_bearer = HTTPBearer(auto_error=False)


def new_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass(frozen=True)
class Principal:
    scope: Scope
    project_id: int | None
    token_id: int | None


def _unauthorized() -> HTTPException:
    # Même réponse pour un jeton absent, inconnu ou révoqué : rien à apprendre.
    return HTTPException(
        status.HTTP_401_UNAUTHORIZED, "jeton invalide", headers={"WWW-Authenticate": "Bearer"}
    )


def _authenticate(creds: HTTPAuthorizationCredentials | None, session: Session) -> ApiToken | None:
    if creds is None or not creds.credentials.startswith(TOKEN_PREFIX):
        return None
    # Recherche par empreinte : la comparaison porte sur un hachage, pas sur le
    # secret, donc pas de fuite exploitable par mesure du temps de réponse.
    token = session.scalar(select(ApiToken).where(ApiToken.token_sha256 == hash_token(creds.credentials)))
    if token is None or token.revoked_at is not None:
        return None
    token.last_used_at = utcnow()
    session.commit()
    return token


Credentials = Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)]
DbSession = Annotated[Session, Depends(get_session)]


def require_ingest(creds: Credentials, session: DbSession) -> Principal:
    token = _authenticate(creds, session)
    if token is None:
        raise _unauthorized()
    if token.scope != Scope.INGEST:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "ce jeton ne permet pas l'envoi de scans")
    return Principal(Scope.INGEST, token.project_id, token.id)


def require_read(creds: Credentials, session: DbSession) -> Principal:
    if creds is None and get_settings().allow_anonymous_read:
        return Principal(Scope.READ, None, None)
    token = _authenticate(creds, session)
    if token is None:
        raise _unauthorized()
    if token.scope != Scope.READ:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "ce jeton ne permet pas la lecture")
    return Principal(Scope.READ, None, token.id)
