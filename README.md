# Kite — Django backend + frontend (one project)

Django serves **both** the API and `kite.html`, so there is nothing else to
run: no Docker, no Postgres, no Live Server, no CORS setup.

## Run it (Windows / PowerShell)

Open this folder (`kite-django`) in VS Code, open a terminal, then:

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python manage.py migrate
python manage.py runserver
```

Now open **http://127.0.0.1:8000** in your browser. Create an account and go.

**If `venv\Scripts\activate` says "running scripts is disabled":** run this once
in the same terminal, then activate again:
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`

**If `python` isn't found:** install Python 3.10+ from python.org and tick
"Add python.exe to PATH" in the installer, then open a NEW terminal.

Next time you only need: `venv\Scripts\activate` then `python manage.py runserver`.

## Mac / Linux

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python manage.py migrate
python manage.py runserver
```

## Handy extras

- `python manage.py test` — runs 13 tests (auth, one-reaction rule, delete permissions, friends/chat...)
- `python manage.py createsuperuser`, then visit http://127.0.0.1:8000/admin to view/moderate users and posts
- Your data lives in `db.sqlite3` (delete that file to start fresh, then `migrate` again)

## Security notes

- Passwords: Django's PBKDF2-SHA256 with a per-user salt — never stored in plain text.
- Access token: 15-minute JWT, kept in JS memory only. Refresh token: random value in an
  `httpOnly` `SameSite=Lax` cookie; only its SHA-256 hash is stored, and it rotates on every refresh.
- Login/signup are rate-limited per IP; login timing doesn't reveal which emails exist.
- Only a post's owner can delete it; chat requires an accepted friendship.

## Going live later

Set `DJANGO_DEBUG=0`, `DJANGO_SECRET_KEY` (long random string), `DJANGO_ALLOWED_HOSTS`
(your domain), run behind HTTPS, and switch `DATABASES` to PostgreSQL. Photos are
currently stored inline as base64 in the database; for real traffic move them to
object storage (S3/R2) and store only the URL.

## API (same shape the frontend already uses)

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | /api/auth/signup, /api/auth/login | no | create account / sign in |
| POST | /api/auth/refresh, /api/auth/logout | cookie | new access token / revoke |
| GET, PATCH | /api/me | yes | profile |
| GET, POST | /api/posts | yes | feed / create post |
| DELETE | /api/posts/\<id\> | yes | delete your own post |
| POST | /api/posts/\<id\>/view | yes | count a view |
| POST | /api/posts/\<id\>/reactions | yes | set / swap / remove your one reaction |
| GET | /api/friends | yes | friends + pending requests |
| POST | /api/friends/requests (+ /\<id\>/accept, /decline) | yes | friend requests |
| GET, POST | /api/chats/\<friendId\> | yes | direct messages |
