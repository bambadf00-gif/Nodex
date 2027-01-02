"""Bearer authentication dependency shared by NODEX API routes."""


from fastapi import HTTPException, Request
def require_api_token(
    request: Request,
):
    session_token = request.cookies.get("nodex_session")
    from backend.app import runtime as main

    if session_token and main.session_is_valid(session_token):
        return
    if not session_token:
        raise HTTPException(
            status_code=401,
            detail="Connexion requise.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    raise HTTPException(
        status_code=401,
        detail="Session expirée ou invalide.",
        headers={"WWW-Authenticate": "Bearer"},
    )
