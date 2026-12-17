"""Limit upload bodies while streaming, before multipart parsing can spool them."""

import asyncio

from starlette.responses import JSONResponse

MAX_REQUEST_BYTES = 6 * 1024 * 1024  # 5 MiB file plus bounded multipart overhead.
MAX_CONCURRENT_UPLOADS = 2  # One Uvicorn worker; at most 12 MiB can be spooled.


class UploadLimitsMiddleware:
    def __init__(self, app):
        self.app = app
        self.active = 0

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http' or scope['path'] != '/api/v1/labs/upload':
            return await self.app(scope, receive, send)
        headers = dict(scope.get('headers', []))
        try:
            length = int(headers.get(b'content-length', b'0'))
            if length < 0:
                raise ValueError
        except ValueError:
            return await JSONResponse({'detail': 'Invalid Content-Length'}, 400)(scope, receive, send)
        if length > MAX_REQUEST_BYTES:
            return await JSONResponse({'detail': 'Upload request exceeds 6 MiB'}, 413)(scope, receive, send)
        # No await between check/increment: atomic within this worker's event loop.
        if self.active >= MAX_CONCURRENT_UPLOADS:
            return await JSONResponse({'detail': 'Upload capacity reached'}, 429,
                                      headers={'Retry-After': '5'})(scope, receive, send)
        self.active += 1
        try:
            # Buffer a bounded body BEFORE invoking the multipart parser. Oversized
            # chunked requests therefore create no parser temporary files.
            body = bytearray()
            async with asyncio.timeout(30):
                while True:
                    message = await receive()
                    if message['type'] == 'http.disconnect':
                        return
                    chunk = message.get('body', b'')
                    if len(body) + len(chunk) > MAX_REQUEST_BYTES:
                        return await JSONResponse({'detail': 'Upload request exceeds 6 MiB'}, 413)(scope, receive, send)
                    body.extend(chunk)
                    if not message.get('more_body', False):
                        break
            delivered = False

            async def buffered_receive():
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {'type': 'http.request', 'body': bytes(body), 'more_body': False}
                return await receive()

            await self.app(scope, buffered_receive, send)
        except TimeoutError:
            await JSONResponse({'detail': 'Upload timed out'}, 408)(scope, receive, send)
        finally:
            self.active -= 1
