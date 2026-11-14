import logging
import threading
import weakref
from collections.abc import Callable

from django.http import HttpRequest
from django.http.response import HttpResponseBase
from django.urls import URLResolver
from guard_core.models import SecurityConfig
from guard_core.sync.core.behavioral import BehavioralProcessor
from guard_core.sync.core.bypass import BypassHandler
from guard_core.sync.core.checks.pipeline import SecurityCheckPipeline
from guard_core.sync.core.events import MetricsCollector, SecurityEventBus
from guard_core.sync.core.initialization import HandlerInitializer
from guard_core.sync.core.responses import ErrorResponseFactory
from guard_core.sync.core.routing import RouteConfigResolver
from guard_core.sync.core.validation import RequestValidator
from guard_core.sync.decorators.base import BaseSecurityDecorator
from guard_core.sync.handlers.cors_handler import CorsHandler
from guard_core.sync.handlers.ratelimit_handler import RateLimitManager
from guard_core.sync.protocols.agent_protocol import SyncAgentHandlerProtocol
from guard_core.sync.protocols.geo_ip_protocol import SyncGeoIPHandler
from guard_core.sync.protocols.redis_protocol import SyncRedisHandlerProtocol
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

from djangoapi_guard._declared_path_params import RouteTableState
from djangoapi_guard.adapters import DjangoResponseFactory


class DjangoGuardState:
    """The attributes DjangoAPIGuard holds, declared once for the mixins."""

    get_response: Callable[[HttpRequest], HttpResponseBase]
    config: SecurityConfig[SyncGuardRequest]
    logger: logging.Logger
    last_cloud_ip_refresh: int
    suspicious_request_counts: dict[str, dict[str, int]]
    last_cleanup: float
    rate_limit_handler: RateLimitManager
    guard_decorator: BaseSecurityDecorator | None
    geo_ip_handler: SyncGeoIPHandler | None
    redis_handler: SyncRedisHandlerProtocol | None
    agent_handler: SyncAgentHandlerProtocol | None
    agent_degraded: bool
    security_pipeline: SecurityCheckPipeline | None
    event_bus: SecurityEventBus
    metrics_collector: MetricsCollector | None
    handler_initializer: HandlerInitializer | None
    response_factory: ErrorResponseFactory | None
    route_resolver: RouteConfigResolver
    validator: RequestValidator | None
    bypass_handler: BypassHandler | None
    behavioral_processor: BehavioralProcessor | None
    _global_throttle_rules: bool
    _guard_response_factory: DjangoResponseFactory
    _cors_handler: CorsHandler | None
    _handlers_initialized: bool
    _path_params_checked: bool
    _init_lock: threading.Lock
    _route_table_lock: threading.Lock
    _decorator_adopted_automatically: bool
    _decorator_ambiguity: str | None
    _unlisted_urlconfs_named: set[str]
    _late_urlconfs_named: set[object]
    _route_table_states: weakref.WeakKeyDictionary[URLResolver, RouteTableState]
