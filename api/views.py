import hashlib
import json
import re
import secrets
from datetime import timedelta
from functools import wraps

from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.db.models import Count, F, Q
from django.http import JsonResponse
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.views.decorators.csrf import csrf_exempt

from .auth_utils import sign_access_token, user_from_request
from .models import (
    Friendship,
    FriendRequest,
    Message,
    Post,
    Reaction,
    RefreshToken,
    User,
)

REFRESH_COOKIE = "kite_refresh"
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def err(message, status=400):
    return JsonResponse({"error": message}, status=status)


def body(request):
    try:
        data = json.loads(request.body or b"{}")
    except (ValueError, UnicodeDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def api(methods, auth=True):
    """Small decorator: method check, JSON errors, and Bearer-token auth.
    CSRF is exempt because these endpoints authenticate with an
    Authorization header (not ambient cookies); the one cookie-based
    endpoint pair (refresh/logout) relies on a SameSite=Lax cookie."""

    def decorator(fn):
        @csrf_exempt
        @wraps(fn)
        def wrapper(request, *args, **kwargs):
            if request.method not in methods:
                return err("Method not allowed.", 405)
            if auth:
                user = user_from_request(request)
                if user is None:
                    return err("Invalid or expired access token.", 401)
                request.kite_user = user
            return fn(request, *args, **kwargs)

        return wrapper

    return decorator


def user_json(u):
    return {
        "id": str(u.id),
        "email": u.email,
        "handle": u.handle,
        "photo_url": u.photo_url,
        "created_at": u.created_at.isoformat(),
    }


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def meets_minimum_strength(pw):
    return (
        isinstance(pw, str)
        and len(pw) >= 8
        and re.search(r"[A-Za-z]", pw) is not None
        and re.search(r"\d", pw) is not None
    )


def throttled(request, limit=20, window=15 * 60):
    """Crude per-IP limiter for signup/login (uses Django's cache)."""
    ip = request.META.get("REMOTE_ADDR", "unknown")
    key = f"kite-auth-throttle:{ip}"
    cache.add(key, 0, window)
    try:
        return cache.incr(key) > limit
    except ValueError:
        cache.set(key, 1, window)
        return False


_dummy_hash = None


def dummy_hash():
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = make_password("not-a-real-password")
    return _dummy_hash


def session_response(user, status=200):
    """Issue an access token (in the JSON) and a rotating refresh token
    (httpOnly cookie, stored server-side only as a hash)."""
    raw = secrets.token_hex(48)
    expires = timezone.now() + timedelta(days=settings.REFRESH_TOKEN_DAYS)
    RefreshToken.objects.create(user=user, token_hash=sha256(raw), expires_at=expires)

    resp = JsonResponse(
        {"accessToken": sign_access_token(user), "user": user_json(user)}, status=status
    )
    resp.set_cookie(
        REFRESH_COOKIE,
        raw,
        max_age=settings.REFRESH_TOKEN_DAYS * 24 * 3600,
        httponly=True,  # JavaScript on the page can never read this
        secure=not settings.DEBUG,
        samesite="Lax",
        path="/api/auth",
    )
    return resp


# --------------------------------------------------------------------------
# auth
# --------------------------------------------------------------------------
@api(["POST"], auth=False)
def signup(request):
    if throttled(request):
        return err("Too many attempts. Please wait a few minutes and try again.", 429)
    data = body(request)
    email = str(data.get("email", "")).strip().lower()
    password = data.get("password")

    if not EMAIL_RE.match(email):
        return err("That doesn't look like a valid email.")
    if not meets_minimum_strength(password):
        return err("Password needs 8+ characters, with a letter and a number.")
    if User.objects.filter(email=email).exists():
        return err("An account with that email already exists.", 409)

    try:
        user = User.objects.create_user(email=email, password=password)
    except IntegrityError:
        return err("An account with that email already exists.", 409)
    return session_response(user, 201)


@api(["POST"], auth=False)
def login(request):
    if throttled(request):
        return err("Too many attempts. Please wait a few minutes and try again.", 429)
    data = body(request)
    email = str(data.get("email", "")).strip().lower()
    password = data.get("password")

    if not EMAIL_RE.match(email) or not isinstance(password, str) or not password:
        return err("Email and password are required.")

    user = User.objects.filter(email=email).first()
    # Always run a password check, even for unknown emails, so response
    # time doesn't reveal which emails have accounts.
    ok = check_password(password, user.password if user else dummy_hash())
    if not user or not ok or not user.is_active:
        return err("Incorrect email or password.", 401)
    return session_response(user)


@api(["POST"], auth=False)
def refresh(request):
    raw = request.COOKIES.get(REFRESH_COOKIE)
    if not raw:
        return err("No refresh token provided.", 401)

    record = (
        RefreshToken.objects.select_related("user").filter(token_hash=sha256(raw)).first()
    )
    if (
        record is None
        or record.revoked_at is not None
        or record.expires_at < timezone.now()
        or not record.user.is_active
    ):
        resp = err("Refresh token invalid or expired. Please log in again.", 401)
        resp.delete_cookie(REFRESH_COOKIE, path="/api/auth")
        return resp

    # Rotate: the old token dies, a new one is issued.
    record.revoked_at = timezone.now()
    record.save(update_fields=["revoked_at"])
    return session_response(record.user)


@api(["POST"], auth=False)
def logout(request):
    raw = request.COOKIES.get(REFRESH_COOKIE)
    if raw:
        RefreshToken.objects.filter(token_hash=sha256(raw), revoked_at__isnull=True).update(
            revoked_at=timezone.now()
        )
    resp = JsonResponse({"ok": True})
    resp.delete_cookie(REFRESH_COOKIE, path="/api/auth")
    return resp


@api(["GET", "PATCH"])
def me(request):
    user = request.kite_user
    if request.method == "PATCH":
        data = body(request)
        handle = data.get("handle")
        photo = data.get("photoUrl")
        if isinstance(handle, str) and handle.strip():
            user.handle = handle.strip()[:60]
        if isinstance(photo, str) and photo:
            user.photo_url = photo
        user.save()
    return JsonResponse({"user": user_json(user)})


@api(["GET"], auth=False)
def health(request):
    return JsonResponse({"ok": True})


# --------------------------------------------------------------------------
# posts
# --------------------------------------------------------------------------
def post_json(p, me_id, reactions):
    return {
        "id": str(p.id),
        "caption": p.caption,
        "score": float(p.score),
        "label": p.label,
        "imageUrl": p.image_url,
        "songTitle": p.song_title,
        "songArtist": p.song_artist,
        "viewsCount": p.views_count,
        "createdAt": p.created_at.isoformat(),
        "mine": p.user_id == me_id,
        "author": {"id": str(p.user_id), "handle": p.user.handle, "photoUrl": p.user.photo_url},
        "reactions": reactions,
    }


@api(["GET", "POST"])
def posts(request):
    me_user = request.kite_user

    if request.method == "GET":
        try:
            limit = max(1, min(int(request.GET.get("limit", 20)), 50))
        except ValueError:
            limit = 20
        before = parse_datetime(request.GET.get("before", "") or "") or timezone.now()

        page = list(
            Post.objects.select_related("user").filter(created_at__lt=before)[:limit]
        )
        ids = [p.id for p in page]

        counts = (
            Reaction.objects.filter(post_id__in=ids)
            .values("post_id", "emoji")
            .annotate(count=Count("id"))
        )
        mine = set(
            Reaction.objects.filter(post_id__in=ids, user=me_user).values_list(
                "post_id", "emoji"
            )
        )
        by_post = {}
        for row in counts:
            by_post.setdefault(row["post_id"], []).append(
                {
                    "emoji": row["emoji"],
                    "count": row["count"],
                    "reactedByMe": (row["post_id"], row["emoji"]) in mine,
                }
            )
        return JsonResponse(
            {"posts": [post_json(p, me_user.id, by_post.get(p.id, [])) for p in page]}
        )

    # POST: create
    data = body(request)
    score = data.get("score")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
        return err("score must be a number between 0 and 10.")

    post = Post.objects.create(
        user=me_user,
        caption=str(data.get("caption") or "")[:200],
        score=round(float(score), 1),
        label=(data.get("label") or None),
        image_url=(data.get("imageUrl") or None),
        song_title=(data.get("songTitle") or None),
        song_artist=(data.get("songArtist") or None),
    )
    return JsonResponse({"post": post_json(post, me_user.id, [])}, status=201)


@api(["DELETE"])
def post_detail(request, post_id):
    post = Post.objects.filter(id=post_id).first()
    if post is None:
        return err("Post not found.", 404)
    if post.user_id != request.kite_user.id:
        return err("You can only delete your own posts.", 403)
    post.delete()
    return JsonResponse({"ok": True})


@api(["POST"])
def post_view(request, post_id):
    updated = Post.objects.filter(id=post_id).update(views_count=F("views_count") + 1)
    if not updated:
        return err("Post not found.", 404)
    return JsonResponse({"viewsCount": Post.objects.get(id=post_id).views_count})


@api(["POST"])
def post_reactions(request, post_id):
    """One reaction per person per post: a new emoji replaces the old one,
    and picking the same emoji again removes it."""
    emoji = str(body(request).get("emoji") or "").strip()
    if not emoji or len(emoji) > 16:
        return err("emoji is required.")
    post = Post.objects.filter(id=post_id).first()
    if post is None:
        return err("Post not found.", 404)

    me_user = request.kite_user
    existing = Reaction.objects.filter(post=post, user=me_user).first()
    if existing and existing.emoji == emoji:
        existing.delete()
        return JsonResponse({"reacted": False, "emoji": None})

    Reaction.objects.update_or_create(post=post, user=me_user, defaults={"emoji": emoji})
    return JsonResponse({"reacted": True, "emoji": emoji})


# --------------------------------------------------------------------------
# friends
# --------------------------------------------------------------------------
def person(u):
    return {"id": str(u.id), "handle": u.handle, "photo_url": u.photo_url}


@api(["GET"])
def friends(request):
    me_user = request.kite_user
    friend_rows = Friendship.objects.filter(user=me_user).select_related("friend")
    incoming = FriendRequest.objects.filter(
        to_user=me_user, status=FriendRequest.PENDING
    ).select_related("from_user")
    outgoing = FriendRequest.objects.filter(
        from_user=me_user, status=FriendRequest.PENDING
    ).select_related("to_user")

    return JsonResponse(
        {
            "friends": [person(f.friend) for f in friend_rows],
            "incomingRequests": [
                {"id": str(r.id), "user_id": str(r.from_user_id),
                 "handle": r.from_user.handle, "photo_url": r.from_user.photo_url}
                for r in incoming
            ],
            "outgoingRequests": [
                {"id": str(r.id), "user_id": str(r.to_user_id),
                 "handle": r.to_user.handle, "photo_url": r.to_user.photo_url}
                for r in outgoing
            ],
        }
    )


@api(["POST"])
def friend_request_create(request):
    to_email = str(body(request).get("toEmail") or "").strip().lower()
    target = User.objects.filter(email=to_email).first()
    if target is None:
        return err("No Kite user with that email.", 404)
    if target.id == request.kite_user.id:
        return err("That's you.")
    FriendRequest.objects.get_or_create(from_user=request.kite_user, to_user=target)
    return JsonResponse({"ok": True}, status=201)


@api(["POST"])
def friend_request_accept(request, request_id):
    with transaction.atomic():
        fr = (
            FriendRequest.objects.select_for_update()
            .filter(id=request_id, to_user=request.kite_user, status=FriendRequest.PENDING)
            .first()
        )
        if fr is None:
            return err("Request not found.", 404)
        fr.status = FriendRequest.ACCEPTED
        fr.save(update_fields=["status"])
        Friendship.objects.get_or_create(user=fr.from_user, friend=fr.to_user)
        Friendship.objects.get_or_create(user=fr.to_user, friend=fr.from_user)
    return JsonResponse({"ok": True})


@api(["POST"])
def friend_request_decline(request, request_id):
    FriendRequest.objects.filter(
        id=request_id, to_user=request.kite_user, status=FriendRequest.PENDING
    ).update(status=FriendRequest.DECLINED)
    return JsonResponse({"ok": True})


# --------------------------------------------------------------------------
# chat
# --------------------------------------------------------------------------
def message_json(m, me_id):
    return {
        "id": str(m.id),
        "from": "me" if m.from_user_id == me_id else "them",
        "type": m.type,
        "text": m.text,
        "imageUrl": m.image_url,
        "score": float(m.score) if m.score is not None else None,
        "createdAt": m.created_at.isoformat(),
    }


@api(["GET", "POST"])
def chat(request, friend_id):
    me_user = request.kite_user
    if not Friendship.objects.filter(user=me_user, friend_id=friend_id).exists():
        return err("You can only message accepted friends.", 403)

    if request.method == "GET":
        msgs = Message.objects.filter(
            Q(from_user=me_user, to_user_id=friend_id)
            | Q(from_user_id=friend_id, to_user=me_user)
        ).order_by("created_at")
        return JsonResponse({"messages": [message_json(m, me_user.id) for m in msgs]})

    data = body(request)
    kind = data.get("type", Message.TEXT)
    if kind not in (Message.TEXT, Message.FIT):
        return err("type must be 'text' or 'fit'.")
    score = data.get("score")
    if score is not None and (isinstance(score, bool) or not isinstance(score, (int, float))):
        return err("score must be a number.")

    msg = Message.objects.create(
        from_user=me_user,
        to_user_id=friend_id,
        type=kind,
        text=data.get("text"),
        image_url=data.get("imageUrl"),
        score=round(float(score), 1) if score is not None else None,
    )
    return JsonResponse({"message": message_json(msg, me_user.id)}, status=201)
