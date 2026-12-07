"""In-process harness: a mock upstream and the guard on ephemeral 127.0.0.1 ports, plus a small HTTP client."""
import asyncio
import json
import os
from dataclasses import dataclass

import aiohttp
from aiohttp import web

from llm_secret_guard import proxy


@dataclass
class Resp:
    status: int
    text: str
    headers: dict

    def json(self):
        return json.loads(self.text)


class Harness:
    def __init__(self, mode, *extra, upstream="mock"):
        self.mode, self.extra, self.upstream = mode, list(extra), upstream
        self.received = []  # raw bodies the mock upstream got

    async def _mock(self, req):
        self.received.append(await req.read())
        return web.json_response({"ok": True})

    async def __aenter__(self):
        mock = web.Application(handler_args={"auto_decompress": False})
        mock.router.add_route("*", "/{p:.*}", self._mock)
        self.up_runner = web.AppRunner(mock)
        await self.up_runner.setup()
        up_site = web.TCPSite(self.up_runner, "127.0.0.1", 0)
        await up_site.start()
        up_port = self.up_runner.addresses[0][1]
        args = ["--port", "0", "--mode", self.mode, "--quiet", "--upstream", f"{self.upstream}=http://127.0.0.1:{up_port}",
                *self.extra]
        self.app, self.guard, self.args = proxy.build(args)
        self.runner = web.AppRunner(self.app)
        await self.runner.setup()
        await web.TCPSite(self.runner, "127.0.0.1", 0).start()
        self.port = self.runner.addresses[0][1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.session = aiohttp.ClientSession()
        return self

    async def __aexit__(self, *exc):
        await self.session.close()
        await self.runner.cleanup()
        await self.up_runner.cleanup()

    async def request(self, method, path, **kw):
        async with self.session.request(method, self.base + path, **kw) as r:
            return Resp(r.status, await r.text(), dict(r.headers))

    async def post(self, body=None, path=None, headers=None, data=None):
        path = path or f"/u/{self.upstream}/v1/messages"
        if body is not None:
            data = json.dumps(body).encode()
            headers = {"Content-Type": "application/json", **(headers or {})}
        return await self.request("POST", path, data=data, headers=headers)

    @property
    def log_path(self):
        return self.guard.log_path

    def log_lines(self):
        if not os.path.exists(self.log_path):
            return []
        with open(self.log_path) as f:
            return [json.loads(x) for x in f if x.strip()]

    async def wait_log(self, pred, timeout=10.0):
        end = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < end:
            hit = [d for d in self.log_lines() if pred(d)]
            if hit:
                return hit
            await asyncio.sleep(0.05)
        raise AssertionError(f"no matching log line in {timeout}s: {self.log_lines()}")


def conf_text(conf, skip=("salt",)):
    """Everything the guard wrote to its config dir (salt excluded), as one string."""
    out = []
    for name in sorted(os.listdir(conf)):
        p = os.path.join(conf, name)
        if name in skip or not os.path.isfile(p):
            continue
        with open(p, errors="replace") as f:
            out.append(f.read())
    return "\n".join(out)
