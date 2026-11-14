from django.http import HttpRequest
from django.http.response import HttpResponseBase
from guard_core.sync.decorators.base import RouteConfig

from djangoapi_guard._urlconf_tracking import UrlconfTrackingMixin
from djangoapi_guard.adapters import (
    DjangoGuardRequest,
    DjangoGuardResponse,
    unwrap_response,
)


class DecoratorRulesMixin(UrlconfTrackingMixin):
    def _check_time_window(self, time_restrictions: dict[str, str]) -> bool:
        if self.validator is None:
            raise RuntimeError("validator not initialized")
        result: bool = self.validator.check_time_window(time_restrictions)
        return result

    def _check_route_ip_access(
        self, client_ip: str, route_config: RouteConfig
    ) -> bool | None:
        from guard_core.sync.core.checks.helpers import check_route_ip_access

        result: bool | None = check_route_ip_access(client_ip, route_config, self)
        return result

    def _check_user_agent_allowed(
        self, user_agent: str, route_config: RouteConfig | None
    ) -> bool:
        from guard_core.sync.core.checks.helpers import check_user_agent_allowed

        result: bool = check_user_agent_allowed(user_agent, route_config, self.config)
        return result

    def _process_decorator_usage_rules(
        self, request: HttpRequest, client_ip: str, route_config: RouteConfig
    ) -> HttpResponseBase | None:
        if self.behavioral_processor is None:
            raise RuntimeError("behavioral_processor not initialized")
        guard_request = DjangoGuardRequest(request)
        refused = self.behavioral_processor.process_usage_rules(
            guard_request, client_ip, route_config
        )
        return None if refused is None else unwrap_response(refused)

    def _process_decorator_return_rules(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
        client_ip: str,
        route_config: RouteConfig,
    ) -> None:
        if self.behavioral_processor is None:
            raise RuntimeError("behavioral_processor not initialized")
        guard_request = DjangoGuardRequest(request)
        guard_response = DjangoGuardResponse(response)
        self.behavioral_processor.process_return_rules(
            guard_request, guard_response, client_ip, route_config
        )

    def _process_behavioral_usage(
        self,
        guard_request: DjangoGuardRequest,
        client_ip: str,
        route_config: RouteConfig | None,
    ) -> HttpResponseBase | None:
        if self.behavioral_processor is None:
            raise RuntimeError("behavioral_processor not initialized")
        has_route_rules = route_config is not None and bool(route_config.behavior_rules)
        if not client_ip or not (has_route_rules or self._global_throttle_rules):
            return None
        refused = self.behavioral_processor.process_usage_rules(
            guard_request, client_ip, route_config
        )
        return None if refused is None else unwrap_response(refused)

    def _get_endpoint_id(self, request: HttpRequest) -> str:
        if self.behavioral_processor is None:
            raise RuntimeError("behavioral_processor not initialized")
        guard_request = DjangoGuardRequest(request)
        result: str = self.behavioral_processor.get_endpoint_id(guard_request)
        return result
