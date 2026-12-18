# govweb-api - backend da Web UI (FastAPI + ODBC 18)
#
# DOIS ALVOS (N5): `runtime` vai para producao SEM o extra [test]; `test`
# acrescenta pytest; HTTPX2 agora e dependencia OIDC de runtime. `runtime` fica por ULTIMO de proposito: sem
# `--target`, o Docker constroi o ultimo estagio - o default tem que ser o
# seguro (mesma licao do collector/Dockerfile).
# base PINADA por digest (R2) - a mesma linha do collector/Dockerfile.
# python:3.12.16-slim-bookworm
ARG FAROL_VERSION=0.1.0
ARG FAROL_REVISION=local-unversioned
FROM python@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df AS base

# PYTHONUNBUFFERED: fora de TTY o stdout do Python e block-buffered (~8 KB) -
# quando o container morre por SIGKILL (OOM, timeout de shutdown, scale-in)
# perdem-se EXATAMENTE as ultimas linhas, que sao as que explicam a falha.
# Num produto de governanca, log de auditoria que nao chega e problema.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# ODBC Driver 18 (mesmo padrao do collector/Dockerfile)
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends curl gnupg2 ca-certificates \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor -o /etc/apt/keyrings/microsoft.gpg \
    && echo "deb [arch=amd64,arm64 signed-by=/etc/apt/keyrings/microsoft.gpg] https://packages.microsoft.com/debian/12/prod bookworm main" > /etc/apt/sources.list.d/mssql-release.list \
    && apt-get update \
    && ACCEPT_EULA=Y apt-get install -y --no-install-recommends msodbcsql18 unixodbc \
    && apt-get purge -y --auto-remove curl gnupg2 \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# uv pelo MESMO mecanismo do collector (era `pip install uv`, sem versao: dois
# jeitos de instalar a mesma ferramenta, nenhum pinado).
# ghcr.io/astral-sh/uv:0.8.17
COPY --from=ghcr.io/astral-sh/uv@sha256:e4644cb5bd56fdc2c5ea3ee0525d9d21eed1603bccd6a21f887a938be7e85be1 /uv /usr/local/bin/uv

WORKDIR /app

# dependencias CONGELADAS pelo uv.lock, antes do codigo (R1) - ver o
# collector/Dockerfile para o porque completo
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv export --frozen --no-dev --no-emit-project --format requirements-txt -o /tmp/req.txt \
 && uv pip install --system -r /tmp/req.txt

COPY src ./src

# nao-root (N2): uid fixo FORA da faixa do host (10001) - e o que politicas
# `runAsNonRoot`/PSS restricted exigem para admitir o pod. Deps instaladas
# em /usr/local (legiveis por todos); o processo nao escreve em disco.
RUN useradd -r -u 10001 -m govapp

EXPOSE 8000
CMD ["python", "-m", "govweb.servidor"]

# --- teste: mesma base, mesmo codigo, MAIS as ferramentas de teste ---
FROM base AS test
RUN --mount=type=cache,target=/root/.cache/uv \
    uv export --frozen --extra test --no-emit-project --format requirements-txt -o /tmp/req-test.txt \
 && uv pip install --system -r /tmp/req-test.txt \
 && uv pip install --system --no-deps .
ARG FAROL_VERSION
ARG FAROL_REVISION
LABEL org.opencontainers.image.title="Farol Web API" \
      org.opencontainers.image.version="${FAROL_VERSION}" \
      org.opencontainers.image.revision="${FAROL_REVISION}"
ENV FAROL_VERSION=${FAROL_VERSION} \
    FAROL_REVISION=${FAROL_REVISION}
USER govapp

# --- producao: o ULTIMO estagio, e o que sai por default ---
FROM base AS runtime
ENV GOVWEB_TRUST_SERVER_CERT=false
RUN uv pip install --system --no-deps .
ARG FAROL_VERSION
RUN --network=none test "$FAROL_VERSION" = "$(python -c 'from importlib.metadata import version; print(version("govweb"))')"
ARG FAROL_REVISION
# Contratos do runtime para atualização independente e rollback.
LABEL io.farol.componente="backend" \
      io.farol.apis="1" \
      io.farol.fila="3" \
      io.farol.autorizacao="1" \
      io.farol.banco="1/farol-v1-20261001/74e5d15c2d9251efaff94623a5428ce12dd8559353171e85e4279c695ab27ebe"
LABEL org.opencontainers.image.title="Farol Web API" \
      org.opencontainers.image.version="${FAROL_VERSION}" \
      org.opencontainers.image.revision="${FAROL_REVISION}"
ENV FAROL_VERSION=${FAROL_VERSION} \
    FAROL_REVISION=${FAROL_REVISION}
USER govapp
