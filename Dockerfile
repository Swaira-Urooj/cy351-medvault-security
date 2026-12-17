FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv/medvault

COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt \
    && groupadd --system medvault \
    && useradd --system --gid medvault --home-dir /srv/medvault medvault \
    && mkdir -p /var/lib/medvault/uploads \
    && chown -R medvault:medvault /srv/medvault /var/lib/medvault

COPY --chown=medvault:medvault app/ app/
COPY --chown=medvault:medvault tests/ tests/
USER medvault

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers", "--workers", "1"]
