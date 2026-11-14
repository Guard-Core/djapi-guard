from django.urls import URLResolver
from guard_core.sync.core.checks.route_prefixes import (
    is_route_check_candidate,
)
from guard_core.sync.decorators.base import BaseSecurityDecorator

from djangoapi_guard._declared_path_params import (
    RouteTableState,
    declares_path_params,
    report_declared_path_params,
)
from djangoapi_guard._decorator_binding import DecoratorBindingMixin


class UrlconfTrackingMixin(DecoratorBindingMixin):
    def _refuse_while_problems_stand(
        self, state: RouteTableState, decorator: BaseSecurityDecorator | None
    ) -> None:
        if state.problems and self.config.fail_on_misconfiguration:
            report_declared_path_params(
                self.config, decorator, problems=list(state.problems)
            )

    def _name_unlisted_urlconf(self, name: str, resolver: URLResolver) -> None:
        if name in self._unlisted_urlconfs_named:
            return
        self._unlisted_urlconfs_named.add(name)
        unchecked = []
        if any(is_route_check_candidate(entry) for entry in self.config.exclude_paths):
            unchecked.append("the exclude_paths route check")
        if declares_path_params(self.guard_decorator, resolver):
            unchecked.append("the path_params report")
        if unchecked:
            self.logger.warning(
                "The urlconf %r was chosen by a request and is neither "
                "ROOT_URLCONF nor listed in settings.GUARD_URLCONFS, so the "
                "startup checks (%s, manage.py check) did not read its routes. "
                "List it in settings.GUARD_URLCONFS to have them read.",
                name,
                ", ".join(unchecked),
            )
