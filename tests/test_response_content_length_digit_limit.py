import pytest
from django.http import StreamingHttpResponse

from djangoapi_guard.adapters import DjangoGuardResponse


def _prefix(declared: str) -> bytes:
    response = StreamingHttpResponse(iter([b"a", b"b"]))
    response["Content-Length"] = declared
    return DjangoGuardResponse(response).read_body_prefix(1 << 20)


def test_a_declared_length_within_the_cap_reads_the_stream_to_its_end() -> None:
    assert _prefix("2") == b"ab"


@pytest.mark.parametrize("digits", [4300, 4301])
def test_a_declared_length_past_the_cap_stops_at_the_first_chunk(digits: int) -> None:
    assert _prefix("9" * digits) == b"a"


def test_an_all_zero_declared_length_past_the_integer_string_limit_is_refused() -> None:
    assert _prefix("0" * 4301) == b"a"
