from django.apps import AppConfig
from django.core.checks import Tags, register


class DjangoAPIGuardConfig(AppConfig):
    name = "djangoapi_guard"

    def ready(self) -> None:
        from djangoapi_guard._declared_path_params import check_declared_path_params
        from djangoapi_guard._urlconf_middleware_order import (
            check_urlconf_middleware_before_the_guard,
        )

        register(check_declared_path_params, Tags.urls)
        register(check_urlconf_middleware_before_the_guard, Tags.urls)
