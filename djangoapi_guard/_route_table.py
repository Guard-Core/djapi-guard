import re
from collections.abc import Iterable
from contextvars import ContextVar

from django.conf import settings
from django.urls import ResolverMatch, URLPattern, URLResolver
from django.urls.resolvers import LocalePrefixPattern, RegexPattern, RoutePattern
from guard_core.sync.core.checks.route_prefixes import regex_route_prefix

# The urlconf a middleware chose for the request being served (django-hosts and
# similar set request.urlconf). The helpers the engine asks about a path have no
# request, so it is held here while the request is served.
_request_urlconf: ContextVar[str | None] = ContextVar("guard_urlconf", default=None)


def _resolve_match(path: str) -> ResolverMatch:
    from django.urls import Resolver404, resolve
    from django.utils import translation

    urlconf = _request_urlconf.get()
    try:
        return resolve(path, urlconf=urlconf)
    except Resolver404:
        language = translation.get_language_from_path(path)
        if language is None:
            raise
        with translation.override(language):
            return resolve(path, urlconf=urlconf)


def _route_ids_of_view(match: ResolverMatch, method: str) -> list[tuple[str, str]]:
    """Where a route decorator was applied to the view, as (place, route id).

    A decorator on the function, on `Class.as_view()` or through
    `method_decorator(name="dispatch")` marks the function Django resolved (as_view
    copies the dispatch attributes onto it); one applied to the class marks the
    class; `method_decorator` on a method marks that method, and only that method
    runs for its HTTP method.
    """
    func = match.func
    places: list[tuple[str, object]] = [("the view function", func)]
    view_class = getattr(func, "view_class", None)
    if view_class is not None:
        # HEAD is served by `get` unless the class defines `head`.
        verbs = [method, "get"] if method == "head" else [method]
        places.append(("the class", view_class))
        places.extend(
            (f"its {verb} method", getattr(view_class, verb, None)) for verb in verbs
        )
    found = [(place, getattr(obj, "_guard_route_id", None)) for place, obj in places]
    return [(place, route_id) for place, route_id in found if route_id]


def _endpoint_id_of_view(match: ResolverMatch) -> str:
    """The per-endpoint rate-limit id. A function keeps `module.qualname`; a class
    based view takes its class; a callable without a `__qualname__` (a partial, an
    instance) takes the id the engine stamped on it, and without a stamp the type
    Django names it by (ResolverMatch's own view path) plus its route, because two
    such views of one type are two routes."""
    owner = getattr(match.func, "view_class", None) or match.func
    qualname = getattr(owner, "__qualname__", None)
    if qualname:
        return f"{owner.__module__}.{qualname}"
    stamped = getattr(owner, "_guard_route_id", None)
    if stamped:
        return str(stamped)
    return f"{type(owner).__module__}.{type(owner).__qualname__}@{match.route}"


def _route_identity(
    match: ResolverMatch,
) -> tuple[object, tuple[tuple[str, str], ...]]:
    params = [(str(index), str(value)) for index, value in enumerate(match.args)]
    params += [(name, str(value)) for name, value in match.kwargs.items()]
    return match.func, tuple(sorted(params))


def _pattern_texts(
    pattern: RegexPattern | RoutePattern | LocalePrefixPattern,
) -> list[str]:
    if isinstance(pattern, LocalePrefixPattern):
        texts = [f"{code}/" for code, _ in settings.LANGUAGES]
        return texts if pattern.prefix_default_language else [*texts, ""]
    if isinstance(pattern, RoutePattern):
        return [re.sub(r"<[^>]*>", "(.*)", str(pattern))]
    return [pattern.regex.pattern.removeprefix("^")]


def _urlconf_prefixes(
    patterns: Iterable[URLPattern | URLResolver], base: str
) -> list[str]:
    prefixes: list[str] = []
    for entry in patterns:
        for text in _pattern_texts(entry.pattern):
            if hasattr(entry, "url_patterns"):
                prefixes.extend(_urlconf_prefixes(entry.url_patterns, base + text))
                continue
            end = "$" if isinstance(entry.pattern, RoutePattern) else ""
            prefixes.append(regex_route_prefix(base + text + end))
    return prefixes
