from django.conf import settings
from django.core.checks import CheckMessage, Error, Warning

GUARD_MIDDLEWARE = "djangoapi_guard.middleware.DjangoAPIGuard"

# Middleware that choose a request's urlconf through request.urlconf. A project's
# own middleware cannot be known here: the first request still catches it.
URLCONF_SETTING_MIDDLEWARE = frozenset(
    {
        "django_hosts.middleware.HostsRequestMiddleware",
        "subdomains.middleware.SubdomainURLRoutingMiddleware",
        "django_tenants.middleware.TenantMainMiddleware",
        "django_tenants.middleware.main.TenantMainMiddleware",
        "django_tenants.middleware.default.DefaultTenantMiddleware",
        "django_tenants.middleware.suspicious.SuspiciousTenantMiddleware",
    }
)


def _report_kind_and_id(config: object) -> tuple[type[Error] | type[Warning], str]:
    if getattr(config, "fail_on_misconfiguration", True) is False:
        return Warning, "djangoapi_guard.W002"
    return Error, "djangoapi_guard.E002"


def check_urlconf_middleware_before_the_guard(**kwargs: object) -> list[CheckMessage]:
    middleware = list(getattr(settings, "MIDDLEWARE", None) or [])
    if GUARD_MIDDLEWARE not in middleware:
        return []
    report, identifier = _report_kind_and_id(
        getattr(settings, "GUARD_SECURITY_CONFIG", None)
    )
    after_the_guard = middleware[middleware.index(GUARD_MIDDLEWARE) + 1 :]
    return [
        report(
            f"{name} sets request.urlconf but is listed after {GUARD_MIDDLEWARE}, "
            "so the guard reads the routes of the wrong urlconf for the requests it "
            "serves.",
            hint=f"List {name} before {GUARD_MIDDLEWARE} in MIDDLEWARE.",
            id=identifier,
        )
        for name in after_the_guard
        if name in URLCONF_SETTING_MIDDLEWARE
    ]
