from django.urls import path

from . import views

# No trailing slashes: these match exactly what the frontend calls.
urlpatterns = [
    path("health", views.health),
    path("auth/signup", views.signup),
    path("auth/login", views.login),
    path("auth/refresh", views.refresh),
    path("auth/logout", views.logout),
    path("me", views.me),
    path("posts", views.posts),
    path("posts/<uuid:post_id>", views.post_detail),
    path("posts/<uuid:post_id>/view", views.post_view),
    path("posts/<uuid:post_id>/reactions", views.post_reactions),
    path("friends", views.friends),
    path("friends/requests", views.friend_request_create),
    path("friends/requests/<uuid:request_id>/accept", views.friend_request_accept),
    path("friends/requests/<uuid:request_id>/decline", views.friend_request_decline),
    path("chats/<uuid:friend_id>", views.chat),
]
