# SQLGuard one-command reproduction image (CF-05 / D4).
#
#   mkdir -p artifacts data/bird      # create them yourself so they are not root-owned
#   docker build -t sqlguard-repro --build-arg GIT_COMMIT="$(git rev-parse HEAD)" .
#   docker run --rm --user "$(id -u):$(id -g)" \
#     -v "$PWD/data/bird:/app/data/bird:ro" \
#     -v "$PWD/artifacts:/app/artifacts" \
#     sqlguard-repro [reproduce_d3.py options]
#
# Or: docker compose -f compose.d3.yml run --rm repro
# The BIRD financial.sqlite snapshot is mounted, never baked into the image.
# --user lets the container write artifacts/ as you; the image itself runs as uid 1000.
# Debian trixie ships SQLite 3.46. Bookworm's 3.40 reports some authorizer denials
# (e.g. CREATE TABLE) as SQLITE_SCHEMA, so 9 tests in tests/security/test_sqlite_authorizer.py
# fail there with db_error instead of db_permission_denied.
FROM python:3.12.13-slim-trixie

ARG EXTRAS=dev
ARG GIT_COMMIT=unknown

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    RUFF_NO_CACHE=true \
    HOME=/tmp \
    USER=sqlguard \
    SQLGUARD_GIT_COMMIT=${GIT_COMMIT}

WORKDIR /app

# Dependencies first so code edits do not invalidate this layer.
# A stub package lets setuptools resolve the project metadata before the real source is copied.
COPY pyproject.toml README.md ./
RUN mkdir -p src/sqlguard && touch src/sqlguard/__init__.py \
    && pip install ".[${EXTRAS}]" \
    && pip uninstall -y sqlguard-agent \
    && rm -rf src build *.egg-info

COPY . .
RUN pip install --no-deps -e . \
    && useradd --create-home --uid 1000 sqlguard \
    && mkdir -p artifacts data/bird \
    && chown -R sqlguard:sqlguard /app

USER sqlguard

ENTRYPOINT ["python", "scripts/reproduce_d3.py"]
