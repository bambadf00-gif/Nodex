"""Bearer authentication dependency shared by NODEX API routes."""

import os
import secrets

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer


bearer_scheme = HTTPBearer(auto_error=False)


def require_api_token(
    credentials: HTTPAuthorizationCredentials | None = Depends(
        bearer_scheme
    ),
):
    expected_token = os.environ.get("NODEX_API_TOKEN")
    if not expected_token:
        raise HTTPException(
            status_code=503,
            detail="L'authentification de l'API n'est pas configurée.",
        )
    provided_token = credentials.credentials if credentials is not None else ""
    if not secrets.compare_digest(provided_token, expected_token):
        raise HTTPException(
            status_code=401,
            detail="Jeton absent ou invalide.",
            headers={"WWW-Authenticate": "Bearer"},
        )
