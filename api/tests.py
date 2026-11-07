import json

from django.core.cache import cache
from django.test import Client, TestCase

from .models import User


def post_json(client, url, data=None, token=None, method="post"):
    kwargs = {"content_type": "application/json"}
    if token:
        kwargs["HTTP_AUTHORIZATION"] = f"Bearer {token}"
    return getattr(client, method)(url, json.dumps(data or {}), **kwargs)


def get(client, url, token=None):
    kwargs = {"HTTP_AUTHORIZATION": f"Bearer {token}"} if token else {}
    return client.get(url, **kwargs)


class KiteApiTests(TestCase):
    def setUp(self):
        cache.clear()  # the login throttle lives in the cache; isolate each test

    def test_login_is_rate_limited(self):
        c = Client()
        codes = [
            post_json(c, "/api/auth/login", {"email": "a@example.com", "password": "wrongpass1"}).status_code
            for _ in range(22)
        ]
        self.assertEqual(codes[0], 401)
        self.assertEqual(codes[-1], 429)  # brute-forcing gets cut off

    def signup(self, client, email="a@example.com", password="correcthorse1"):
        r = post_json(client, "/api/auth/signup", {"email": email, "password": password})
        self.assertEqual(r.status_code, 201, r.content)
        return r.json()

    # ---- auth -------------------------------------------------------
    def test_signup_validation_and_duplicates(self):
        c = Client()
        r = post_json(c, "/api/auth/signup", {"email": "bad", "password": "correcthorse1"})
        self.assertEqual(r.status_code, 400)
        r = post_json(c, "/api/auth/signup", {"email": "a@example.com", "password": "short1"})
        self.assertEqual(r.status_code, 400)
        r = post_json(c, "/api/auth/signup", {"email": "a@example.com", "password": "nodigitshere"})
        self.assertEqual(r.status_code, 400)
        self.signup(c)
        r = post_json(Client(), "/api/auth/signup", {"email": "A@Example.com", "password": "correcthorse1"})
        self.assertEqual(r.status_code, 409)  # email is case-insensitive

    def test_password_is_hashed_not_stored_plain(self):
        self.signup(Client())
        stored = User.objects.get(email="a@example.com").password
        self.assertNotIn("correcthorse1", stored)
        self.assertTrue(stored.startswith("pbkdf2_sha256$"))

    def test_login_only_works_with_correct_credentials(self):
        self.signup(Client())
        c = Client()
        self.assertEqual(post_json(c, "/api/auth/login", {"email": "a@example.com", "password": "wrongpass1"}).status_code, 401)
        self.assertEqual(post_json(c, "/api/auth/login", {"email": "nobody@example.com", "password": "correcthorse1"}).status_code, 401)
        r = post_json(c, "/api/auth/login", {"email": "a@example.com", "password": "correcthorse1"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("accessToken", r.json())

    def test_refresh_cookie_flags_and_rotation(self):
        c = Client()
        self.signup(c)
        cookie = c.cookies["kite_refresh"]
        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["samesite"], "Lax")
        old = cookie.value

        r = c.post("/api/auth/refresh")
        self.assertEqual(r.status_code, 200)
        self.assertNotEqual(c.cookies["kite_refresh"].value, old)

        replay = Client()
        replay.cookies["kite_refresh"] = old
        self.assertEqual(replay.post("/api/auth/refresh").status_code, 401)  # rotated token is dead

    def test_logout_revokes_refresh_token(self):
        c = Client()
        self.signup(c)
        old = c.cookies["kite_refresh"].value
        self.assertEqual(c.post("/api/auth/logout").status_code, 200)
        replay = Client()
        replay.cookies["kite_refresh"] = old
        self.assertEqual(replay.post("/api/auth/refresh").status_code, 401)

    def test_protected_routes_need_a_valid_token(self):
        c = Client()
        for url in ["/api/me", "/api/posts", "/api/friends"]:
            self.assertEqual(get(c, url).status_code, 401)
            self.assertEqual(get(c, url, token="garbage").status_code, 401)
        tok = self.signup(c)["accessToken"]
        self.assertEqual(get(c, "/api/me", tok).status_code, 200)

    # ---- posts ------------------------------------------------------
    def make_post(self, client, token, **extra):
        payload = {"caption": "fit", "score": 8.2, "label": "Catching Wind 💨",
                   "imageUrl": "data:image/jpeg;base64,AAAA",
                   "songTitle": "Levitating", "songArtist": "Dua Lipa"}
        payload.update(extra)
        return post_json(client, "/api/posts", payload, token)

    def test_post_create_list_and_validation(self):
        c = Client()
        tok = self.signup(c)["accessToken"]
        self.assertEqual(self.make_post(c, tok, score=11).status_code, 400)
        self.assertEqual(self.make_post(c, tok, score="9").status_code, 400)
        self.assertEqual(self.make_post(c, tok).status_code, 201)

        posts = get(c, "/api/posts?limit=30", tok).json()["posts"]
        self.assertEqual(len(posts), 1)
        p = posts[0]
        self.assertTrue(p["mine"])
        self.assertEqual(p["songTitle"], "Levitating")
        self.assertEqual(p["viewsCount"], 0)
        self.assertEqual(p["score"], 8.2)

    def test_only_owner_can_delete(self):
        a, b = Client(), Client()
        ta = self.signup(a, "a@example.com")["accessToken"]
        tb = self.signup(b, "b@example.com")["accessToken"]
        pid = self.make_post(a, ta).json()["post"]["id"]

        self.assertEqual(post_json(b, f"/api/posts/{pid}", token=tb, method="delete").status_code, 403)
        self.assertEqual(post_json(a, f"/api/posts/{pid}", token=ta, method="delete").status_code, 200)
        self.assertEqual(post_json(a, f"/api/posts/{pid}", token=ta, method="delete").status_code, 404)

    def test_only_one_reaction_per_person_per_post(self):
        a, b = Client(), Client()
        ta = self.signup(a, "a@example.com")["accessToken"]
        tb = self.signup(b, "b@example.com")["accessToken"]
        pid = self.make_post(a, ta).json()["post"]["id"]
        url = f"/api/posts/{pid}/reactions"

        post_json(b, url, {"emoji": "🔥"}, tb)
        post_json(b, url, {"emoji": "✨"}, tb)       # replaces 🔥
        post_json(a, url, {"emoji": "🔥"}, ta)

        reactions = {r["emoji"]: r for r in get(b, "/api/posts", tb).json()["posts"][0]["reactions"]}
        self.assertEqual(reactions["✨"]["count"], 1)
        self.assertTrue(reactions["✨"]["reactedByMe"])
        self.assertEqual(reactions["🔥"]["count"], 1)        # only a's now
        self.assertFalse(reactions["🔥"]["reactedByMe"])

        r = post_json(b, url, {"emoji": "✨"}, tb)           # same again = remove
        self.assertFalse(r.json()["reacted"])
        reactions = {r["emoji"] for r in get(b, "/api/posts", tb).json()["posts"][0]["reactions"]}
        self.assertEqual(reactions, {"🔥"})

    def test_view_counter(self):
        c = Client()
        tok = self.signup(c)["accessToken"]
        pid = self.make_post(c, tok).json()["post"]["id"]
        self.assertEqual(post_json(c, f"/api/posts/{pid}/view", token=tok).json()["viewsCount"], 1)
        self.assertEqual(post_json(c, f"/api/posts/{pid}/view", token=tok).json()["viewsCount"], 2)

    # ---- friends + chat --------------------------------------------
    def test_friend_flow_and_chat_permissions(self):
        a, b, c3 = Client(), Client(), Client()
        ja = self.signup(a, "a@example.com")
        jb = self.signup(b, "b@example.com")
        jc = self.signup(c3, "c@example.com")
        ta, tb, tc = ja["accessToken"], jb["accessToken"], jc["accessToken"]
        a_id, b_id = ja["user"]["id"], jb["user"]["id"]

        # chat is blocked until they're friends
        self.assertEqual(get(a, f"/api/chats/{b_id}", ta).status_code, 403)

        self.assertEqual(post_json(a, "/api/friends/requests", {"toEmail": "b@example.com"}, ta).status_code, 201)
        self.assertEqual(post_json(a, "/api/friends/requests", {"toEmail": "nope@example.com"}, ta).status_code, 404)
        self.assertEqual(post_json(a, "/api/friends/requests", {"toEmail": "a@example.com"}, ta).status_code, 400)

        incoming = get(b, "/api/friends", tb).json()["incomingRequests"]
        self.assertEqual(len(incoming), 1)
        req_id = incoming[0]["id"]

        # the sender can't accept their own request
        self.assertEqual(post_json(a, f"/api/friends/requests/{req_id}/accept", token=ta).status_code, 404)
        self.assertEqual(post_json(b, f"/api/friends/requests/{req_id}/accept", token=tb).status_code, 200)

        self.assertEqual(len(get(a, "/api/friends", ta).json()["friends"]), 1)
        self.assertEqual(len(get(b, "/api/friends", tb).json()["friends"]), 1)

        self.assertEqual(post_json(a, f"/api/chats/{b_id}", {"type": "text", "text": "nice fit"}, ta).status_code, 201)
        msgs = get(b, f"/api/chats/{a_id}", tb).json()["messages"]
        self.assertEqual([(m["from"], m["text"]) for m in msgs], [("them", "nice fit")])

        # a non-friend can't read or write the thread
        self.assertEqual(get(c3, f"/api/chats/{a_id}", tc).status_code, 403)
        self.assertEqual(post_json(c3, f"/api/chats/{a_id}", {"text": "hi"}, tc).status_code, 403)

    def test_frontend_is_served(self):
        r = Client().get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"Kite", b"".join(r.streaming_content))
