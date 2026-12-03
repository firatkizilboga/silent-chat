from fastapi import APIRouter, HTTPException, status
from app.models.auth import (
    AliasRequest,
    ChallengeResponse,
    RegisterCompleteRequest,
    LoginCompleteRequest,
    TokenResponse,
)
from app.services.security import create_access_token
from app.db import db
import secrets
from datetime import datetime, timedelta, UTC
import base64
import re
from app.services.silent_lib import (
    InvalidAuthSignature,
    SILENT_AUTH_LOGIN,
    SILENT_AUTH_REGISTER,
    SILENT_ERR_AUTH_FAILED,
    SILENT_ERR_BAD_ARG,
    SILENT_ERR_BAD_KEY,
    SILENT_ERR_BAD_SUITE,
    SILENT_OK,
    auth_verify,
)

router = APIRouter()

# Keyed by nonce so multiple clients can have concurrent challenges.
challenge_storage = {}
_CHALLENGE_TTL = timedelta(minutes=5)
_MAX_PENDING_CHALLENGES = 10000


def _prune_expired_challenges():
    now = datetime.now(UTC)
    expired = [k for k, v in challenge_storage.items() if now - v["timestamp"] > _CHALLENGE_TTL]
    for k in expired:
        del challenge_storage[k]
    if len(challenge_storage) >= _MAX_PENDING_CHALLENGES:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many pending challenges; try again later",
        )


def _verify_key(public_key, data, signed_data, *, alias, purpose):
    if not isinstance(public_key, str) or not public_key.startswith("sc2:"):
        raise ValueError("Unsupported public key format; expected sc2: bundle")
    bundle = base64.b64decode(public_key[4:], validate=True)
    alias_bytes = alias.encode("utf-8") if isinstance(alias, str) else alias
    rc = auth_verify(bundle, purpose, alias_bytes, data, signed_data)
    if rc == SILENT_OK:
        return True
    if rc == SILENT_ERR_AUTH_FAILED:
        raise InvalidAuthSignature()
    if rc in (SILENT_ERR_BAD_KEY, SILENT_ERR_BAD_SUITE, SILENT_ERR_BAD_ARG):
        raise ValueError(f"Invalid v2 key or auth parameters (status={rc})")
    raise ValueError(f"libsilent verification error (status={rc})")


@router.post("/register-challenge", response_model=ChallengeResponse)
async def register_challenge(request: AliasRequest):
    if await db.get_user(request.alias):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Alias already taken"
        )

    alias = request.alias
    if alias.lower() != alias:
        raise HTTPException(
            status_code=status.HTTP_406_NOT_ACCEPTABLE,
            detail="Only lowercase letters allowed.",
        )

    if not re.match(r"^[a-z0-9._:-]+$", alias):
        raise HTTPException(
            status_code=status.HTTP_406_NOT_ACCEPTABLE,
            detail="Only alpha numericals, dots, underscores, colons and dashes are allowed.",
        )

    if len(alias) > 64:
        raise HTTPException(
            status_code=status.HTTP_406_NOT_ACCEPTABLE,
            detail="Username cannot exceed 64 characters.",
        )

    _prune_expired_challenges()
    nonce = secrets.token_urlsafe(32)
    challenge_storage[nonce] = {
        "alias": request.alias,
        "timestamp": datetime.now(UTC),
        "type": "register",
    }
    return ChallengeResponse(nonce=nonce)


@router.post("/register-complete", status_code=status.HTTP_201_CREATED)
async def register_complete(request: RegisterCompleteRequest):
    challenge_info = challenge_storage.get(request.nonce)

    if not challenge_info or challenge_info.get("type") != "register":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Challenge not found or expired",
        )

    if challenge_info["alias"] != request.alias:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Alias mismatch"
        )

    if datetime.now(UTC) - challenge_info["timestamp"] > timedelta(minutes=5):
        del challenge_storage[request.nonce]
        raise HTTPException(
            status_code=status.HTTP_408_REQUEST_TIMEOUT, detail="Challenge expired"
        )

    try:
        _verify_key(
            request.publicKey,
            request.nonce.encode("utf-8"),
            base64.b64decode(request.signedNonce, validate=True),
            alias=request.alias,
            purpose=SILENT_AUTH_REGISTER,
        )

    except InvalidAuthSignature:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid signature"
        )
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid public key or signature format",
        )

    # Atomically consume challenge BEFORE any await to prevent concurrent reuse / KeyError.
    if challenge_storage.pop(request.nonce, None) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Challenge not found or expired",
        )

    created = await db.add_user({"alias": request.alias, "publicKey": request.publicKey})
    if not created:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Alias already taken"
        )

    return {"message": "User registered successfully"}


@router.post("/login-challenge", response_model=ChallengeResponse)
async def login_challenge(request: AliasRequest):
    if not await db.get_user(request.alias):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="User not found"
        )

    _prune_expired_challenges()
    nonce = secrets.token_urlsafe(32)
    challenge_storage[nonce] = {
        "alias": request.alias,
        "timestamp": datetime.now(UTC),
        "type": "login",
    }
    return ChallengeResponse(nonce=nonce)


@router.post("/login-complete", response_model=TokenResponse)
async def login_complete(request: LoginCompleteRequest):
    # Fetch user BEFORE touching challenge_storage so all challenge checks and
    # single-use consumption execute synchronously with zero await TOCTOU.
    user_info = await db.get_user(request.alias)
    if not user_info:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="User not found"
        )

    challenge_info = challenge_storage.get(request.nonce)
    if not challenge_info or challenge_info.get("type") != "login":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Login challenge not found or invalid",
        )

    if challenge_info["alias"] != request.alias:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Alias mismatch"
        )

    if datetime.now(UTC) - challenge_info["timestamp"] > _CHALLENGE_TTL:
        challenge_storage.pop(request.nonce, None)
        raise HTTPException(
            status_code=status.HTTP_408_REQUEST_TIMEOUT, detail="Challenge expired"
        )

    try:
        _verify_key(
            user_info["publicKey"],
            request.nonce.encode("utf-8"),
            base64.b64decode(request.signedChallenge, validate=True),
            alias=request.alias,
            purpose=SILENT_AUTH_LOGIN,
        )

    except InvalidAuthSignature:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid signature"
        )
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid signature format"
        )

    challenge_storage.pop(request.nonce, None)
    access_token = create_access_token(data={"sub": request.alias})
    return {"token": access_token}
