from wf_peering.exceptions import CheckError
from wf_peering.protocol.netpolicy import Target
from wf_peering.settings import settings
from wf_peering.utils import netcheck
import asyncio, httpx2, pytest


@pytest.mark.parametrize("path", ["//elsewhere/x", "/\\elsewhere", "/x\r\nHost: bad", "/x#hidden"])
async def test_ambiguous_request_paths_are_rejected_before_connecting(path):
    with pytest.raises(CheckError, match="INVALID_PATH"):
        await netcheck.fetch(Target("https", "example.org", 443, False), "192.0.2.1", path)


@pytest.mark.parametrize("url", ["https://example.org:bad/ref", "https://[broken/ref",
                                 "https://@example.org/ref", "https://example.org/ref#fragment"])
async def test_malformed_reference_urls_return_a_controlled_error(monkeypatch, url):
    monkeypatch.setattr(settings, "reference_hosts", ["example.org"])
    with pytest.raises(CheckError, match="REFERENCE_HOST_NOT_ALLOWED"):
        await netcheck.reference(url)


async def test_json_parser_recursion_failure_is_controlled(monkeypatch):
    async def get(*args): return {"status": 200, "body": b"[]"}
    def loads(data): raise RecursionError()
    monkeypatch.setattr(netcheck, "get", get)
    monkeypatch.setattr(netcheck.json, "loads", loads)
    status, data, response = await netcheck.get_json("https://example.org", "/")
    assert status == 200 and data is None


@pytest.mark.parametrize("mode,code", [("compressed", "ENCODING_NOT_ALLOWED"),
                                      ("large", "RESPONSE_TOO_LARGE"), ("slow", "TIMEOUT")])
async def test_responses_have_a_size_and_total_time_bound(monkeypatch, mode, code):
    class Body(httpx2.AsyncByteStream):
        async def __aiter__(self):
            if mode == "slow": await asyncio.sleep(1)
            yield b"0123456789"

    async def respond(request):
        assert request.headers["accept-encoding"] == "identity"
        return httpx2.Response(200, headers={"content-encoding": "gzip"} if mode == "compressed" else {}, stream=Body())

    client = httpx2.AsyncClient
    monkeypatch.setattr(netcheck.httpx2, "AsyncClient", lambda **kwargs: client(transport=httpx2.MockTransport(respond)))
    monkeypatch.setattr(settings, "timeout", 0.02)
    with pytest.raises(CheckError, match=code):
        await netcheck.fetch(Target("https", "example.org", 443, False), "192.0.2.1", "/", 5)
