import inspect
import os
import posixpath
import threading
import time
import weakref
from collections import OrderedDict
from collections.abc import Callable
from pathlib import Path

from django.conf import settings
from django.contrib.staticfiles import finders
from django.contrib.staticfiles.views import serve as staticfiles_serve
from django.core.exceptions import ImproperlyConfigured, SuspiciousFileOperation
from django.http import HttpRequest, HttpResponse
from django.http.response import HttpResponseBase
from django.urls import URLResolver, get_resolver
from django.utils._os import safe_join
from django.utils.cache import patch_vary_headers
from django.views.static import serve as static_serve
from guard_core.exceptions import GuardRedisError
from guard_core.protocols.response_protocol import GuardResponse
from guard_core.sync.adapter_support import (
    hold_app_scope,
    observe_sampled_key,
    release_app_scope,
)
from guard_core.sync.decorators.base import BaseSecurityDecorator, RouteConfig
from guard_core.sync.handlers.cloud_handler import cloud_handler_for
from guard_core.sync.handlers.cors_handler import CorsHandler, is_preflight
from guard_core.sync.handlers.ratelimit_handler import RateLimitManager
from guard_core.sync.protocols.agent_protocol import JsonValue
from guard_core.sync.protocols.request_protocol import SyncGuardRequest
from guard_core.sync.utils import extract_client_ip, setup_custom_logging

from djangoapi_guard._declared_path_params import (
    report_declared_path_params,
    route_table_holds,
    walk_route_table,
)
from djangoapi_guard._decorator_adoption import (
    alive_decorators,
    ambiguity_message,
    listed_urlconfs,
    resolve_decorator,
    startup_resolvers,
)
from djangoapi_guard._decorator_rules import DecoratorRulesMixin
from djangoapi_guard._route_table import (
    _endpoint_id_of_view,
    _request_urlconf,
    _resolve_match,
    _route_identity,
    _route_ids_of_view,
    _urlconf_prefixes,
)
from djangoapi_guard.adapters import (
    DjangoGuardRequest,
    DjangoGuardResponse,
    DjangoResponseFactory,
    set_request_attribute,
    unwrap_response,
)

_decorator_missing_warned = False
_GUARD_URLCONF_ATTRIBUTE = "_guard_urlconf_seen"


_several_warned: set[object] = set()


_INIT_OUTAGE_SAMPLE_WINDOW_SECONDS = 60
_INIT_OUTAGE_SAMPLE_KEY = "redis_unavailable_during_initialization"
_init_outage_lock = threading.Lock()
_init_outage_samples: OrderedDict[str, float] = OrderedDict()


def _sample_init_outage_line() -> bool:
    return observe_sampled_key(
        _init_outage_samples,
        _init_outage_lock,
        _INIT_OUTAGE_SAMPLE_KEY,
        window=_INIT_OUTAGE_SAMPLE_WINDOW_SECONDS,
        max_tracked=1,
    )


class DjangoAPIGuard(DecoratorRulesMixin):
    def __init__(
        self,
        get_response: Callable[[HttpRequest], HttpResponseBase],
    ) -> None:
        self.get_response = get_response

        config = getattr(settings, "GUARD_SECURITY_CONFIG", None)
        if config is None:
            raise ImproperlyConfigured(
                "DjangoAPIGuard requires settings.GUARD_SECURITY_CONFIG to be "
                "a SecurityConfig instance"
            )
        self.config = config

        self.logger = setup_custom_logging(
            self.config.custom_log_file, log_format=self.config.log_format
        )
        self.last_cloud_ip_refresh = 0
        self.suspicious_request_counts = {}
        self.last_cleanup = time.time()
        self.rate_limit_handler = RateLimitManager(self.config)
        self.guard_decorator = None
        self.geo_ip_handler = None
        self.redis_handler = None
        self.agent_handler = None
        self.security_pipeline = None
        self.metrics_collector = None
        self.handler_initializer = None
        self.response_factory = None
        self.validator = None
        self.bypass_handler = None
        self.behavioral_processor = None
        self._global_throttle_rules = False
        self._guard_response_factory = DjangoResponseFactory()
        self._cors_handler = (
            CorsHandler(self.config) if self.config.enable_cors else None
        )
        self._handlers_initialized = False
        self._path_params_checked = False
        self._init_lock = threading.Lock()
        self._route_table_lock = threading.Lock()
        self._decorator_adopted_automatically = False
        self._decorator_ambiguity = None
        self._unlisted_urlconfs_named = set()
        self._late_urlconfs_named = set()
        self._route_table_states = weakref.WeakKeyDictionary()

        self._configure_security_headers(self.config)
        self._init_redis_handler()
        self._init_agent_handler()
        self._init_core_components()
        self._init_route_resolver()
        self._build_event_bus_and_contexts()
        self._build_security_pipeline()
        self._report_route_misconfigurations_at_startup()

    @property
    def guard_response_factory(self) -> DjangoResponseFactory:
        return self._guard_response_factory

    @property
    def agent_stats(self) -> dict[str, JsonValue]:
        if self.agent_handler is None:
            return {"enabled": False, "degraded": self.agent_degraded}
        handler_stats = self.agent_handler.get_stats()
        return {"enabled": True, "degraded": self.agent_degraded, **handler_stats}

    def _assert_initialized(self) -> None:
        if self.bypass_handler is None:
            raise RuntimeError("bypass_handler not initialized")
        if self.behavioral_processor is None:
            raise RuntimeError("behavioral_processor not initialized")
        if self.response_factory is None:
            raise RuntimeError("response_factory not initialized")

    def _populate_guard_state(
        self, guard_request: DjangoGuardRequest, request: HttpRequest
    ) -> None:
        from django.urls import Resolver404

        state = guard_request.state
        try:
            match = _resolve_match(request.path_info)
            state.guard_route_template = match.route
            state.guard_endpoint_id = _endpoint_id_of_view(match)
            view_func = getattr(match.func, "view_class", None) or match.func
            route_ids = _route_ids_of_view(match, (request.method or "get").lower())
            if route_ids:
                state.guard_route_id = route_ids[0][1]
                self._warn_once_decorator_missing()
                self._warn_once_decorators_in_several_places(view_func, route_ids)
            if getattr(self.security_pipeline, "needs_route_identity", False):
                state.guard_route_identity = _route_identity(match)
        except Resolver404:
            state.guard_route_unresolved = True

    def _warn_once_decorators_in_several_places(
        self, view: object, route_ids: list[tuple[str, str]]
    ) -> None:
        if len({route_id for _, route_id in route_ids}) < 2 or view in _several_warned:
            return
        _several_warned.add(view)
        places = ", ".join(place for place, _ in route_ids)
        self.logger.warning(
            "Route decorators are applied to %s of %s: their rules are not merged, "
            "only those of %s are enforced. Apply the decorators in one place.",
            places,
            getattr(view, "__qualname__", view),
            route_ids[0][0],
        )

    def _warn_once_decorator_missing(self) -> None:
        global _decorator_missing_warned
        if self.guard_decorator is not None or _decorator_missing_warned:
            return
        _decorator_missing_warned = True
        self.logger.warning(
            "A decorated view was reached but no decorator is registered with "
            "DjangoAPIGuard, so its route decorators are not enforced. Build the "
            "decorator with djangoapi_guard.SecurityDecorator (adopted "
            "automatically when it is the only one) or set "
            "settings.GUARD_DECORATOR to the decorator or its dotted path."
        )

    def resolve_route(
        self, path: str
    ) -> tuple[tuple[object, tuple[tuple[str, str], ...]], ...]:
        from django.urls import Resolver404

        try:
            return (_route_identity(_resolve_match(path)),)
        except Resolver404:
            return ()

    def static_file_exists(self, path: str) -> bool:
        from django.urls import Resolver404

        try:
            match = _resolve_match(path)
        except Resolver404:
            return False
        served = match.kwargs.get("path")
        if not isinstance(served, str):
            return False
        view = inspect.unwrap(match.func)
        relative = posixpath.normpath(served).lstrip("/")
        try:
            if view is static_serve:
                root = match.kwargs.get("document_root")
                return root is not None and Path(safe_join(root, relative)).is_file()
            if view is staticfiles_serve:
                found = finders.find(relative)
                return isinstance(found, str) and os.path.isfile(found)
        except SuspiciousFileOperation:
            return False
        return False

    def static_route_prefixes(self) -> tuple[str, ...]:
        return tuple(
            prefix
            for resolver in startup_resolvers()
            for prefix in _urlconf_prefixes(resolver.url_patterns, "")
        )

    def _ensure_handlers_initialized(
        self, request: HttpRequest
    ) -> HttpResponseBase | None:
        if self._handlers_initialized:
            self._complete_decorator_adoption()
            return None
        e = self._initialize_handlers_once()
        if e is not None:
            if self.config.passive_mode:
                if _sample_init_outage_line():
                    self.logger.error(
                        "Redis unavailable during initialization: %s "
                        "(passive_mode=True, request passed through unguarded)",
                        e,
                    )
                return self.get_response(request)
            self.logger.error("Redis unavailable during initialization: %s", e)
            return self._attach_cors_headers(
                self._redis_unavailable_response(), request
            )
        self._complete_decorator_adoption()
        return None

    def _initialize_handlers_once(self) -> GuardRedisError | None:
        with self._init_lock:
            if self._handlers_initialized:
                return None
            self._adopt_decorator()
            if not self._path_params_checked:
                report_declared_path_params(self.config, self.guard_decorator)
                self._path_params_checked = True
            try:
                self._initialize_handlers()
            except GuardRedisError as e:
                return e
            self._handlers_initialized = True
            return None

    def _handle_preflight(
        self,
        request: HttpRequest,
        guard_request: DjangoGuardRequest,
        request_headers: dict[str, str],
    ) -> HttpResponseBase | None:
        cors_handler = self._cors_handler
        if cors_handler is None:
            return None
        if not is_preflight(request.method or "", request_headers):
            return None
        blocking = self._execute_security_pipeline(guard_request)
        if blocking:
            return self._attach_cors_headers(blocking, request)
        return self._build_preflight_response(cors_handler, request_headers)

    def __call__(self, request: HttpRequest) -> HttpResponseBase:
        self._check_route_table(request)
        early_response = self._ensure_handlers_initialized(request)
        if early_response is not None:
            return early_response

        self._assert_initialized()
        token = hold_app_scope(self.config)
        urlconf = getattr(request, "urlconf", None)
        set_request_attribute(request, _GUARD_URLCONF_ATTRIBUTE, urlconf)
        urlconf_token = _request_urlconf.set(urlconf)
        try:
            return self._call_after_init(request)
        finally:
            _request_urlconf.reset(urlconf_token)
            release_app_scope(token)

    def process_view(
        self,
        request: HttpRequest,
        view_func: object,
        _view_args: tuple[object, ...],
        _view_kwargs: dict[str, object],
    ) -> HttpResponseBase | None:
        """Django has chosen the urlconf the view comes from. A middleware placed
        after this one that set `request.urlconf` made the guard resolve the route
        in another urlconf, so the view's route rules were not enforced: refuse
        before the view runs (or log, with fail_on_misconfiguration=False)."""
        if _GUARD_URLCONF_ATTRIBUTE not in request.__dict__:
            return None
        urlconf = getattr(request, "urlconf", None)
        if urlconf == request.__dict__[_GUARD_URLCONF_ATTRIBUTE]:
            return None
        message = (
            f"request.urlconf was set to {urlconf!r} by a middleware listed after "
            "DjangoAPIGuard, so the guard resolved this request's route in another "
            "urlconf and its route rules were not enforced. List DjangoAPIGuard "
            "after the middleware that sets request.urlconf."
        )
        if urlconf not in self._late_urlconfs_named:
            self._late_urlconfs_named.add(urlconf)
            self.logger.error(message)
        if not self.config.fail_on_misconfiguration:
            return None
        response = self.create_error_response(500, "Guard misconfiguration")
        return self._attach_cors_headers(unwrap_response(response), request)

    def _adopt_decorator(self) -> None:
        adopted = resolve_decorator() if self.guard_decorator is None else None
        if adopted is not None:
            self._adopt(adopted)

    def _walk_route_table_again(self, resolver: URLResolver, urlconf: object) -> None:
        with self._route_table_lock:
            if urlconf is not None and resolver not in self._route_table_states:
                self._meet_request_urlconf(resolver)
            decorator = self.guard_decorator
            known = self._route_table_states.get(resolver)
            if known is not None and route_table_holds(resolver, known):
                self._refuse_while_problems_stand(known, decorator)
                return
            state = walk_route_table(
                resolver, decorator, foreign=self._decorator_ambiguity is None
            )
            self._route_table_states[resolver] = state
            report_declared_path_params(
                self.config, decorator, problems=list(state.problems), log_refusal=True
            )

    def _check_route_table(self, request: HttpRequest) -> None:
        urlconf = getattr(request, "urlconf", None)
        if (
            urlconf is None
            and self.guard_decorator is None
            and self._decorator_ambiguity is None
        ):
            return
        resolver = get_resolver(urlconf)
        state = self._route_table_states.get(resolver)
        if state is None or not route_table_holds(resolver, state):
            self._walk_route_table_again(resolver, urlconf)
        else:
            self._refuse_while_problems_stand(state, self.guard_decorator)
        self._refuse_while_decorator_is_ambiguous()

    def _report_route_misconfigurations_at_startup(self) -> None:
        handler_initializer = self.handler_initializer
        if handler_initializer is None:
            raise RuntimeError("handler_initializer not initialized")
        self._adopt_decorator()
        handler_initializer.report_route_misconfigurations()
        if self.guard_decorator is not None:
            report_declared_path_params(self.config, self.guard_decorator)
            self._path_params_checked = True
        self.geo_ip_handler = handler_initializer.geo_ip_handler

    def set_decorator_handler(
        self, decorator_handler: BaseSecurityDecorator | None
    ) -> None:
        # The engine goes first: it can raise, and then nothing here changes. The
        # contexts bind after it returns, so a request on another thread never sees
        # the decorator before its ban manager is injected.
        initializer = self.handler_initializer
        if initializer is not None:
            initializer.adopt_decorator(decorator_handler)
            self.geo_ip_handler = initializer.geo_ip_handler
        self._bind_decorator(decorator_handler)
        if self._handlers_initialized:
            self._complete_decorator_adoption()

    def _adopt(self, decorator: BaseSecurityDecorator) -> None:
        self.set_decorator_handler(decorator)
        self._decorator_adopted_automatically = (
            getattr(settings, "GUARD_DECORATOR", None) is None
        )

    def _find_decorator_ambiguity(self) -> None:
        """A urlconf read after startup can bring a second decorator (the first
        one was adopted, or none was). Only a decorator this middleware chose
        itself is refused: one named by the setting or by set_decorator_handler is
        the app's choice, and the engine already warns about a route it does not
        know."""
        explicit = getattr(settings, "GUARD_DECORATOR", None) is not None or (
            self.guard_decorator is not None
            and not self._decorator_adopted_automatically
        )
        if explicit:
            return
        alive = alive_decorators()
        if len(alive) > 1:
            message = ambiguity_message(alive)
            if message != self._decorator_ambiguity:
                self._decorator_ambiguity = message
                self.logger.error(
                    "%s%s",
                    message,
                    " Every request is refused until this is fixed."
                    if self.config.fail_on_misconfiguration
                    else " fail_on_misconfiguration=False keeps serving with "
                    "the decorator already in use.",
                )
        elif alive and self.guard_decorator is None:
            self._adopt(alive[0])

    def _meet_request_urlconf(self, resolver: URLResolver) -> None:
        name = getattr(resolver.urlconf_name, "__name__", resolver.urlconf_name)
        list(resolver.url_patterns)
        if name in {settings.ROOT_URLCONF, *listed_urlconfs()}:
            return
        self._find_decorator_ambiguity()
        self._name_unlisted_urlconf(str(name), resolver)

    def _build_security_pipeline(self) -> None:
        from guard_core.sync.core.checks import build_default_pipeline

        pipeline = build_default_pipeline(self)
        self.security_pipeline = pipeline
        self.logger.info(
            f"Security pipeline initialized with {len(pipeline)} checks: "
            f"{pipeline.get_check_names()}"
        )

    def _call_after_init(self, request: HttpRequest) -> HttpResponseBase:
        bypass_handler = self.bypass_handler
        if bypass_handler is None:
            raise RuntimeError("bypass_handler not initialized")
        route_resolver = self.route_resolver

        set_request_attribute(request, "_guard_request_start_time", time.time())
        guard_request = DjangoGuardRequest(request)
        self._populate_guard_state(guard_request, request)

        request_headers = dict(request.headers)

        def wrapped_call_next(_guard_req: SyncGuardRequest) -> GuardResponse:
            return DjangoGuardResponse(self.get_response(request))

        preflight_response = self._handle_preflight(
            request, guard_request, request_headers
        )
        if preflight_response is not None:
            return preflight_response

        passthrough = bypass_handler.handle_passthrough(
            guard_request, wrapped_call_next
        )
        if passthrough is not None:
            return self._attach_cors_headers(unwrap_response(passthrough), request)

        client_ip = extract_client_ip(guard_request, self.config, self.agent_handler)
        route_config = route_resolver.get_route_config(guard_request)

        bypass = bypass_handler.handle_security_bypass(
            guard_request, wrapped_call_next, route_config=route_config
        )
        if bypass is not None:
            return self._attach_cors_headers(unwrap_response(bypass), request)

        blocking = self._execute_security_pipeline(guard_request)
        if blocking:
            return self._attach_cors_headers(blocking, request)

        throttled = self._process_behavioral_usage(
            guard_request, client_ip, route_config
        )
        if throttled is not None:
            return self._attach_cors_headers(throttled, request)

        response = self.get_response(request)
        return self._finalize_response(request, response, route_config)

    def _execute_security_pipeline(
        self, guard_request: DjangoGuardRequest
    ) -> HttpResponseBase | None:
        if self.security_pipeline:
            result = self.security_pipeline.execute(guard_request)
            if result is not None:
                return unwrap_response(result)
        return None

    def _build_preflight_response(
        self, cors_handler: CorsHandler, request_headers: dict[str, str]
    ) -> HttpResponseBase:
        preflight = cors_handler.build_preflight_response(request_headers)
        response = HttpResponse(preflight.body, status=preflight.status_code)
        for key, value in preflight.headers.items():
            response[key] = value
        return response

    def _attach_cors_headers(
        self, response: HttpResponseBase, request: HttpRequest
    ) -> HttpResponseBase:
        if self._cors_handler is None:
            return response
        cors_headers = self._cors_handler.build_response_headers(dict(request.headers))
        for key, value in cors_headers.items():
            if key.lower() == "vary":
                patch_vary_headers(
                    response, [name.strip() for name in value.split(",")]
                )
            else:
                response[key] = value
        return response

    def _redis_unavailable_response(self) -> HttpResponseBase:
        guard_response = self.create_error_response(
            503, "Service temporarily unavailable"
        )
        guard_response.headers["Retry-After"] = "5"
        return unwrap_response(guard_response)

    def _finalize_response(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
        route_config: RouteConfig | None,
    ) -> HttpResponseBase:
        start_time = getattr(request, "_guard_request_start_time", time.time())
        response_time = time.time() - start_time
        processed = self._process_response(
            request, response, response_time, route_config
        )
        return self._attach_cors_headers(processed, request)

    def _process_response(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
        response_time: float,
        route_config: RouteConfig | None,
    ) -> HttpResponseBase:
        if self.response_factory is None:
            raise RuntimeError("response_factory not initialized")
        if self.behavioral_processor is None:
            raise RuntimeError("behavioral_processor not initialized")
        guard_request = DjangoGuardRequest(request)
        guard_response = DjangoGuardResponse(response)
        result = self.response_factory.process_response(
            guard_request,
            guard_response,
            response_time,
            route_config,
            process_behavioral_rules=self.behavioral_processor.process_return_rules,
            process_global_behavioral_rules=(
                self.behavioral_processor.process_global_return_rules
            ),
        )
        return unwrap_response(result)

    def refresh_cloud_ip_ranges(self) -> None:
        if not self.config.block_cloud_providers:
            return
        providers: set[str] = {
            str(provider) for provider in self.config.block_cloud_providers
        }
        cloud_handler_for(self.config).refresh_async(
            providers,
            ttl=self.config.cloud_ip_refresh_interval,
        )
        self.last_cloud_ip_refresh = int(time.time())

    def create_error_response(
        self, status_code: int, default_message: str
    ) -> GuardResponse:
        if self.response_factory is None:
            raise RuntimeError("response_factory not initialized")
        return self.response_factory.create_error_response(status_code, default_message)

    def reset(self) -> None:
        self.rate_limit_handler.reset()
