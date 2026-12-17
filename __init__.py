"""Chat Guard — PIN lock + at-rest vault for sensitive chats."""

from __future__ import annotations


def register(ctx) -> None:
    """The Python half of Chat Guard is HTTP-only.

    The router lives in ``dashboard/plugin_api.py`` (declared via the
    dashboard ``manifest.json`` ``api`` key) and is mounted by the gateway
    at ``/api/plugins/chat-guard/``. There are no tools, hooks or platforms
    to register — this no-op exists because the plugin loader requires a
    ``register()`` entry point.
    """
    return None


__all__ = ["register"]