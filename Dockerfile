# One image for all Python services (ledger, gateway, init jobs, CLI). Build context: repo root.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
COPY --from=ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# DejaVu font: only for generating synthetic attack documents with non-Latin characters.
RUN apt-get update \
 && apt-get install -y --no-install-recommends fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project

COPY services services
COPY shared shared
COPY policies policies
COPY config config
COPY data_gen data_gen

RUN useradd --create-home --uid 10001 app && mkdir -p /inbox && chown app:app /inbox
USER app
EXPOSE 8000
CMD ["uvicorn", "services.ledger.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
