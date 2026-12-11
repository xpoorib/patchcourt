"""GitHub integration via the official REST API.

Security posture:

* tokens come from the environment only (``GITHUB_TOKEN`` by default);
* the client is read-only unless an explicit publish method is called;
* publishing requires confirmation (``require_confirmation``) and is never
  automatic;
* PatchCourt never merges, approves via the review API, labels or closes a PR;
  it posts a *comment* only.
"""

from patchcourt.github.client import GitHubClient, GitHubError
from patchcourt.github.pr import PullRequestReviewer

__all__ = ["GitHubClient", "GitHubError", "PullRequestReviewer"]
