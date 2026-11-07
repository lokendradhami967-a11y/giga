from datetime import timedelta

import jwt
from django.conf import settings
from django.utils import timezone

from .models import User


def sign_access_token(user):
    """Short-lived JWT, sent by the frontend as 'Authorization: Bearer ...'."""
    now = timezone.now()
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "iat": now,
        "exp": now + timedelta(minutes=settings.ACCESS_TOKEN_MINUTES),
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm="HS256")


def user_from_request(request):
    """Return the User for a valid Bearer token, else None."""
    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme != "Bearer" or not token:
        return None
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        return None
    return User.objects.filter(id=payload.get("sub"), is_active=True).first()
