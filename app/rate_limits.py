"""Shared PostgreSQL fixed-window limits, committed even when login fails."""

import hashlib
import hmac
import os
from datetime import UTC, datetime

from fastapi import HTTPException

from app.db import connect_db

WINDOW_SECONDS = 300


def enforce_auth_limits(request, email: str, action: str) -> None:
    # Ignore forwarded headers. Uvicorn is configured with --no-proxy-headers.
    client = request.client.host if request.client else 'unknown'
    secret = os.environ.get('MEDVAULT_JWT_SECRET', '')
    if len(secret.encode()) < 32:
        raise HTTPException(503, 'Authentication is not configured')
    bucket = int(datetime.now(UTC).timestamp()) // WINDOW_SECONDS
    limits = [(f'{action}:client:{client}', 30), (f'{action}:account:{email}', 10)]
    exceeded = False
    with connect_db() as connection:
        connection.execute('DELETE FROM auth_rate_limits WHERE window_id < %s', (bucket - 1,))
        for identity, maximum in limits:
            digest = hmac.new(secret.encode(), identity.encode(), hashlib.sha256).hexdigest()
            row = connection.execute('''INSERT INTO auth_rate_limits (key, window_id, attempts)
                VALUES (%s,%s,1) ON CONFLICT (key, window_id)
                DO UPDATE SET attempts=auth_rate_limits.attempts+1 RETURNING attempts''',
                (digest, bucket)).fetchone()
            exceeded |= row['attempts'] > maximum
    if exceeded:
        retry = WINDOW_SECONDS - int(datetime.now(UTC).timestamp()) % WINDOW_SECONDS
        raise HTTPException(429, 'Too many authentication requests', headers={'Retry-After': str(retry)})
