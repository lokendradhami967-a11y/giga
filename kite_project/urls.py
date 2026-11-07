from django.conf import settings
from django.contrib import admin
from django.http import FileResponse, Http404
from django.urls import include, path


def index(request):
    """Serve the Kite frontend from Django itself, so the page and the API
    share one origin (no CORS setup, and the refresh cookie just works)."""
    page = settings.BASE_DIR / "frontend" / "kite.html"
    if not page.exists():
        raise Http404("frontend/kite.html not found")
    return FileResponse(open(page, "rb"), content_type="text/html; charset=utf-8")


urlpatterns = [
    path("", index),
    path("admin/", admin.site.urls),
    path("api/", include("api.urls")),
]
