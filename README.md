# Giga — Django Social API + Frontend

> A self-contained social web app where Django serves both the REST API and the frontend — no Docker, no external DB, no CORS setup.

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![Django](https://img.shields.io/badge/Django-092E20?logo=django&logoColor=white)
![JWT](https://img.shields.io/badge/Auth-JWT-000000?logo=jsonwebtokens&logoColor=white)

## What's Inside

- **Authentication** — email sign-up / login, 15-minute JWT access token in JS memory, rotating hashed refresh token in an `httpOnly` `SameSite=Lax` cookie, rate limiting, and logout/revocation
- **Posts** — create, feed, view counting, and owner-only deletion
- **Reactions** — one reaction per user per post, with swap / remove
- **Friends & Chat** — friend requests (send / accept / decline) and direct messages gated by accepted friendship
- **Admin panel** — moderate users and posts
- **13 automated tests** covering auth, reaction rules, delete permissions, and friends/chat

## Run Locally

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python manage.py migrate
python manage.py runserver
```

Open **http://127.0.0.1:8000**, create an account, and go.

```powershell
python manage.py test          # 13 tests
python manage.py createsuperuser
```

## API Overview

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/auth/signup`, `/api/auth/login` | Account creation & sign-in |
| POST | `/api/auth/refresh`, `/api/auth/logout` | Token rotation & revocation |
| GET, PATCH | `/api/me` | Profile |
| GET, POST | `/api/posts` | Feed & create post |
| POST | `/api/posts/<id>/reactions` | Set / swap / remove a reaction |
| GET, POST | `/api/friends/requests` | Friend requests |
| GET, POST | `/api/chats/<friendId>` | Direct messages |

## Security Notes

Passwords use PBKDF2-SHA256 with per-user salts; refresh tokens are stored only as SHA-256 hashes; login timing doesn't reveal whether an email exists.

---

Built as a hands-on full-stack & backend security project by **Lokendra Singh Dhami**.
