from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from app.db import db
from app.services.security import get_current_user
from app.services.webpush import get_vapid_keys, validate_subscription_fields

router = APIRouter()


class PushSubscriptionKeys(BaseModel):
    p256dh: str
    auth: str


class PushSubscriptionRequest(BaseModel):
    endpoint: str
    keys: PushSubscriptionKeys


class PushUnsubscribeRequest(BaseModel):
    endpoint: str


@router.get("/vapid-public-key")
async def vapid_public_key():
    """Return the server's URL-safe base64 VAPID public key for PushManager.subscribe()."""
    public_key, _ = await get_vapid_keys()
    return {"publicKey": public_key}


@router.post("/subscribe", status_code=status.HTTP_201_CREATED)
async def subscribe_push(
    sub: PushSubscriptionRequest,
    current_user: str = Depends(get_current_user),
):
    """Register or refresh a Web Push subscription for the authenticated user."""
    try:
        validate_subscription_fields(sub.endpoint, sub.keys.p256dh, sub.keys.auth)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid push subscription: {exc}",
        )

    await db.upsert_push_subscription(
        user_alias=current_user,
        endpoint=sub.endpoint,
        p256dh=sub.keys.p256dh,
        auth=sub.keys.auth,
    )
    return {"status": "subscribed"}


@router.post("/unsubscribe")
async def unsubscribe_push(
    req: PushUnsubscribeRequest,
    current_user: str = Depends(get_current_user),
):
    """Remove a Web Push subscription for the authenticated user."""
    removed = await db.delete_push_subscription(current_user, req.endpoint)
    return {"status": "unsubscribed", "removed": removed}
