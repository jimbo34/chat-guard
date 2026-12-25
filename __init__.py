"""Chat Guard plugin entry point.

Desktop-only: all behaviour lives in ``desktop/plugin.js`` (PIN cover,
lock glyphs, palette commands, status-bar chip). There is no Python
backend, dashboard, or HTTP API. This module exists only because the
plugin loader requires a top-level ``register`` entry point; it does
nothing.
"""


def register(ctx):
    return None
