# python:3.12-slim, pinned by digest so a rebuild cannot pick up a different base silently.
ARG PYTHON_IMAGE=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

FROM ${PYTHON_IMAGE} AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
WORKDIR /build
COPY pyproject.toml ./
COPY app ./app
# Every runtime dependency ships a wheel, so no compiler is installed even in this stage.
# pip itself is removed from the venv: the runtime image never installs anything.
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install . \
    && /opt/venv/bin/pip uninstall --yes pip

FROM ${PYTHON_IMAGE}
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=prod
# The base image's own pip goes too, so nothing in the runtime image can install packages.
RUN python -m pip uninstall --yes --no-cache-dir pip \
    && groupadd --system --gid 10001 vmp \
    && useradd --system --uid 10001 --gid vmp --no-create-home --shell /usr/sbin/nologin vmp
COPY --from=build /opt/venv /opt/venv
WORKDIR /srv/vmp
COPY alembic.ini ./
COPY migrations ./migrations
# With no arguments: migrate, then replace the shell with uvicorn so it gets signals as PID 1.
# With arguments: run them instead (worker resume, seed scripts). No variable is expanded.
COPY --chmod=0555 <<'EOF' /usr/local/bin/vmp-entrypoint
#!/bin/sh
set -eu
if [ "$#" -gt 0 ]; then
    exec "$@"
fi
alembic upgrade head
exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-server-header
EOF
USER vmp:vmp
EXPOSE 8000
HEALTHCHECK --interval=5s --timeout=3s --start-period=20s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"]
ENTRYPOINT ["/usr/local/bin/vmp-entrypoint"]
