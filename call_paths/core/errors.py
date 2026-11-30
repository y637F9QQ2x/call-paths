"""Exceptions raised by the Call Paths core.

Every error the core raises on purpose derives from :class:`CallPathsError`, so
callers can catch one type.  Parsers never let ``IndexError``, ``KeyError``,
``RecursionError`` or similar escape: malformed input always surfaces as one of
the classes below.
"""

from __future__ import annotations

__all__ = [
    "CallPathsError",
    "GraphError",
    "LimitError",
    "ParseError",
    "PatternError",
    "ResolveError",
    "SearchCancelled",
]


class CallPathsError(Exception):
    """Base class of every error raised by the Call Paths core."""


class GraphError(CallPathsError, ValueError):
    """An invalid node id, edge, search parameter or graph limit."""


class LimitError(GraphError):
    """A hard cap (node count, edge count, ...) would be exceeded."""


class SearchCancelled(CallPathsError):
    """A cooperative ``should_stop`` callback asked a long operation to stop."""


class PatternError(CallPathsError, ValueError):
    """A name pattern is invalid, too large or considered unsafe to run."""

    def __init__(self, message: str, position: int | None = None) -> None:
        super().__init__(message)
        self.position = position


class ResolveError(CallPathsError, LookupError):
    """A function reference did not resolve to exactly one node.

    ``candidates`` holds the equally good matches when the reference is
    ambiguous; ``suggestions`` holds similar names when nothing matched.
    """

    def __init__(
        self,
        message: str,
        query: str = "",
        candidates: tuple[int, ...] = (),
        suggestions: tuple[int, ...] = (),
    ) -> None:
        super().__init__(message)
        self.query = query
        self.candidates = tuple(candidates)
        self.suggestions = tuple(suggestions)

    @property
    def ambiguous(self) -> bool:
        return len(self.candidates) > 1


class ParseError(CallPathsError, ValueError):
    """Serialized input is malformed or exceeds a hard cap."""
