"""Optional FastAPI backend for the web dashboard.

The API is a *view* over the review history and pipeline — the CLI remains
fully functional without it.  All endpoints are read-only except
``POST /api/reviews``, which runs a review of an already-configured local
repository path (never a remote one) and never executes repository code.
"""

from patchcourt.api.app import create_app

__all__ = ["create_app"]
