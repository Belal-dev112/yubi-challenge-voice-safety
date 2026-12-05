# Pinned interpreter; every Python package is pinned and hash-checked.
FROM python:3.13.7-slim-bookworm AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/src \
    PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
WORKDIR /app
COPY requirements.lock ./
RUN pip install --require-hashes --only-binary=:all: -r requirements.lock
COPY pyproject.toml ./
COPY src ./src
COPY data ./data

FROM base AS test
COPY requirements-dev.lock ./
RUN pip install --require-hashes --only-binary=:all: -r requirements-dev.lock
COPY tests ./tests
CMD ["python", "-m", "pytest", "-p", "no:cacheprovider"]

# Last stage, so a plain `docker build .` produces the runtime image.
FROM base AS runtime
RUN useradd --create-home auditor && mkdir out && chown auditor out
USER auditor
ENTRYPOINT ["python", "-m", "voiceguard"]
CMD ["demo"]
