import django.conf
from django.http import HttpRequest, HttpResponse
from django.test import RequestFactory
from guard_core.models import SecurityConfig
from guard_core.sync.handlers.cloud_handler import cloud_handler_for
from guard_core.sync.protocols.request_protocol import SyncGuardRequest
from guard_core.sync.testing import OfflineCloudIpStore

from djangoapi_guard.middleware import DjangoAPIGuard

INSIDE = "203.0.113.7"
OUTSIDE = "198.51.100.9"


def _status_for_client(address: str) -> int:
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_agent=False,
        enable_penetration_detection=False,
        block_cloud_providers=frozenset({"AWS", "GCP", "Azure"}),
    )
    config.cloud_ip_store = OfflineCloudIpStore([f"{INSIDE}/32"])
    cloud_handler_for(config, bind=True)
    django.conf.settings.GUARD_SECURITY_CONFIG = config

    def get_response(request: HttpRequest) -> HttpResponse:
        return HttpResponse("OK", status=200)

    middleware = DjangoAPIGuard(get_response)
    cloud_handler_for(config).refresh()
    request = RequestFactory().get("/")
    request.META["REMOTE_ADDR"] = address
    return middleware(request).status_code


def test_a_client_inside_the_cloud_ranges_is_blocked_unpatched() -> None:
    assert _status_for_client(INSIDE) == 403


def test_a_client_outside_the_cloud_ranges_is_allowed() -> None:
    assert _status_for_client(OUTSIDE) == 200
