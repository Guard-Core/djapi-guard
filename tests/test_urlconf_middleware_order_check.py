import pytest
from django.core.checks import CheckMessage, Error, Warning, run_checks
from django.test import override_settings

from tests.wsgi_sweep_support import config

GUARD = "djangoapi_guard.middleware.DjangoAPIGuard"
HOSTS = "django_hosts.middleware.HostsRequestMiddleware"
SESSIONS = "django.contrib.sessions.middleware.SessionMiddleware"
INSTALLED = ["django.contrib.contenttypes", "django.contrib.auth", "djangoapi_guard"]


def _order_messages(middleware: list[str], **config_fields: bool) -> list[CheckMessage]:
    with override_settings(
        INSTALLED_APPS=INSTALLED,
        MIDDLEWARE=middleware,
        GUARD_SECURITY_CONFIG=config(**config_fields),
    ):
        messages = run_checks()
    return [
        m for m in messages if m.id in {"djangoapi_guard.E002", "djangoapi_guard.W002"}
    ]


def test_a_urlconf_setting_middleware_after_the_guard_is_an_error() -> None:
    messages = _order_messages([SESSIONS, GUARD, HOSTS], fail_on_misconfiguration=True)

    assert [type(m) for m in messages] == [Error]
    assert [m.id for m in messages] == ["djangoapi_guard.E002"]
    assert HOSTS in messages[0].msg
    assert messages[0].hint == f"List {HOSTS} before {GUARD} in MIDDLEWARE."


def test_the_flag_off_makes_it_a_warning() -> None:
    messages = _order_messages([GUARD, HOSTS], fail_on_misconfiguration=False)

    assert [type(m) for m in messages] == [Warning]
    assert [m.id for m in messages] == ["djangoapi_guard.W002"]


def test_the_urlconf_setting_middleware_before_the_guard_is_clean() -> None:
    assert (
        _order_messages([HOSTS, SESSIONS, GUARD], fail_on_misconfiguration=True) == []
    )


def test_without_the_guard_in_middleware_nothing_is_flagged() -> None:
    assert _order_messages([SESSIONS, HOSTS], fail_on_misconfiguration=True) == []


@pytest.mark.parametrize(
    "name",
    [
        "subdomains.middleware.SubdomainURLRoutingMiddleware",
        "django_tenants.middleware.TenantMainMiddleware",
        "django_tenants.middleware.main.TenantMainMiddleware",
        "django_tenants.middleware.default.DefaultTenantMiddleware",
        "django_tenants.middleware.suspicious.SuspiciousTenantMiddleware",
    ],
)
def test_the_other_known_urlconf_setting_middleware_are_flagged(name: str) -> None:
    messages = _order_messages([GUARD, name], fail_on_misconfiguration=True)

    assert [m.id for m in messages] == ["djangoapi_guard.E002"]
    assert name in messages[0].msg
