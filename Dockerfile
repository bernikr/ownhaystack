FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim

WORKDIR /app

ENV UV_COMPILE_BYTECODE=1
ENV UV_LINK_MODE=copy
ENV AUTH_FILE=/data/auth.json
ENV KEY_FOLDER=/data/keys

COPY pyproject.toml uv.lock README.md LICENSE ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project --no-dev

COPY ownhaystack ./ownhaystack
# Install the package as a wheel, then drop the source tree so the container
# runs the installed module rather than the local source directory.
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-editable --no-dev \
    && rm -rf ownhaystack

ENV PATH="/app/.venv/bin:$PATH"

ENTRYPOINT []
CMD ["python", "-m", "ownhaystack"]
