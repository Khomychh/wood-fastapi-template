# Етап 1: збірка віртуального середовища з залежностями й самим пакетом
FROM python:3.14-slim AS builder

COPY --from=ghcr.io/astral-sh/uv:0.12 /uv /bin/uv

# Байткод компілюється при збірці, а не при першому запуску.
# copy — бо кеш uv змонтовано з іншої файлової системи, hardlink неможливий
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0

WORKDIR /app

# Спершу лише залежності: цей шар перезбирається тільки при зміні uv.lock
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    uv sync --locked --no-dev --no-install-project

# Потім сам застосунок. --no-editable: пакет копіюється у .venv, тож src/ у фінальному образі не потрібен
COPY . .
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-editable


# Етап 2: фінальний образ без uv, компіляторів і вихідного коду
FROM python:3.14-slim

# Застосунок працює не від root: зламаний процес не отримає прав на весь контейнер
RUN groupadd --system app && useradd --system --gid app --no-create-home app

WORKDIR /app
COPY --from=builder --chown=app:app /app/.venv /app/.venv
# Міграції запускаються з цього ж образу: alembic upgrade head
COPY --chown=app:app alembic.ini ./
COPY --chown=app:app migrations ./migrations

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1

USER app
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"]

# Кількість воркерів — змінна WEB_CONCURRENCY (uvicorn читає її сам), за замовчуванням 1.
# --proxy-headers: IP клієнта з X-Forwarded-For, але лише від адрес із FORWARDED_ALLOW_IPS
CMD ["uvicorn", "wood.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
