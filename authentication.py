import uuid
from datetime import datetime, timedelta, timezone as dt_timezone

import jwt
from django.conf import settings
from django.utils import timezone
from rest_framework import authentication, exceptions

from .models import BlacklistedToken, User


ACCESS_TTL_MINUTES = 30
REFRESH_TTL_DAYS = 7
ALGORITHM = "HS256"


def _build_token(user_id, token_type, expires_delta):
    now = timezone.now()
    payload = {
        "sub": str(user_id),
        "type": token_type,
        "jti": uuid.uuid4().hex,
        "iat": int(now.timestamp()),
        "exp": int((now + expires_delta).timestamp()),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=ALGORITHM)


def create_token_pair(user):
    return {
        "access": _build_token(user.id, "access", timedelta(minutes=ACCESS_TTL_MINUTES)),
        "refresh": _build_token(user.id, "refresh", timedelta(days=REFRESH_TTL_DAYS)),
    }


def decode_token(raw_token):
    try:
        payload = jwt.decode(raw_token, settings.SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.ExpiredSignatureError as exc:
        raise exceptions.AuthenticationFailed("Token expired.") from exc
    except jwt.InvalidTokenError as exc:
        raise exceptions.AuthenticationFailed("Invalid token.") from exc
    return payload


def blacklist_token(raw_token):
    payload = decode_token(raw_token)
    expires_at = datetime.fromtimestamp(payload["exp"], tz=dt_timezone.utc)
    BlacklistedToken.objects.get_or_create(
        jti=payload["jti"], defaults={"user_id": payload["sub"], "expires_at": expires_at}
    )
    return payload


class JWTAuthentication(authentication.BaseAuthentication):
    def authenticate(self, request):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return None

        raw_token = auth_header.split(" ", 1)[1]
        payload = decode_token(raw_token)
        if payload.get("type") != "access":
            raise exceptions.AuthenticationFailed("Access token required.")

        if BlacklistedToken.objects.filter(jti=payload.get("jti")).exists():
            raise exceptions.AuthenticationFailed("Token has been invalidated.")

        try:
            user = User.objects.get(id=payload["sub"])
        except User.DoesNotExist as exc:
            raise exceptions.AuthenticationFailed("User not found.") from exc

        return (user, payload)
