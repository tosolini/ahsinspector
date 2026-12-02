# syntax=docker/dockerfile:1

FROM eclipse-temurin:21-jre AS ksc-builder

ARG KSC_VERSION=0.11
RUN apt-get update && apt-get install -y --no-install-recommends curl unzip ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL "https://github.com/kaitai-io/kaitai_struct_compiler/releases/download/${KSC_VERSION}/kaitai-struct-compiler-${KSC_VERSION}.zip" -o /tmp/ksc.zip \
    && unzip -q /tmp/ksc.zip -d /opt \
    && ln -s "/opt/kaitai-struct-compiler-${KSC_VERSION}/bin/kaitai-struct-compiler" /usr/local/bin/ksc \
    && rm -f /tmp/ksc.zip

WORKDIR /schemas
COPY schemas/ahs.ksy schemas/ahsbb.ksy ./

RUN mkdir -p /generated/ahs_kaitai \
    && touch /generated/ahs_kaitai/__init__.py \
    && ksc -t python --python-package ahs_kaitai --outdir /generated/ahs_kaitai ahs.ksy ahsbb.ksy

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/opt/ahs_generated

WORKDIR /app

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system appuser \
    && useradd --system --gid appuser --create-home appuser

COPY requirements.txt ./
RUN pip install --no-cache-dir --upgrade "pip>=26.2.0" "setuptools>=83.0.0" \
    && pip install --no-cache-dir -r requirements.txt

COPY --from=ksc-builder /generated /opt/ahs_generated
COPY --chown=appuser:appuser app ./app
COPY --chown=appuser:appuser tests ./tests

RUN chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
