from starlette.responses import JSONResponse


class LocalSecurityMiddleware:

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        kind = scope["type"]

        if kind not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return

        headers = scope.get("headers", [])
        hosts = [
            value.decode("latin-1").lower()
            for key, value in headers
            if key.lower() == b"host"
        ]
        origins = [
            value.decode("latin-1")
            for key, value in headers
            if key.lower() == b"origin"
        ]

        server = scope.get("server")
        port = server[1] if server else None

        allowed_hosts = {
            f"127.0.0.1:{port}",
            f"localhost:{port}",
        }

        if port == 80:
            allowed_hosts.update({"127.0.0.1", "localhost"})

        allowed_origins = {
            f"http://{host}" for host in allowed_hosts
        }

        client = scope.get("client")
        local_client = bool(
            client and client[0] in {"127.0.0.1", "::1"}
        )

        allowed = (
            local_client
            and len(hosts) == 1
            and hosts[0] in allowed_hosts
            and len(origins) <= 1
            and (
                not origins
                or origins[0] in allowed_origins
            )
        )

        if not allowed:
            if kind == "websocket":
                await send({
                    "type": "websocket.close",
                    "code": 1008,
                })
            else:
                response = JSONResponse(
                    {"detail": "Local access only."},
                    status_code=403,
                )
                await response(scope, receive, send)
            return

        await self.app(scope, receive, send)
