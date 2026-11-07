from django.contrib import admin

from .models import Friendship, FriendRequest, Message, Post, Reaction, User


@admin.register(User)
class UserAdmin(admin.ModelAdmin):
    list_display = ("email", "handle", "created_at", "is_active")
    search_fields = ("email", "handle")
    readonly_fields = ("password", "last_login")


@admin.register(Post)
class PostAdmin(admin.ModelAdmin):
    list_display = ("user", "caption", "score", "views_count", "created_at")
    search_fields = ("caption", "user__email")


admin.site.register(Reaction)
admin.site.register(FriendRequest)
admin.site.register(Friendship)
admin.site.register(Message)
