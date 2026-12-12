# syntax=docker/dockerfile:1
# BioCybe — Linux x86_64. Utiliser BIOCYBE_EXTRAS=web pour le profil API.
# Le constructeur et l'image finale partagent exactement le même ABI Python.
ARG PYTHON_VERSION=3.12
FROM cgr.dev/chainguard/wolfi-base@sha256:bfabb3bc945076de490603cd5bd0592c5cc1ae32b5f98450816754a08bd0ab3b AS base
ARG PYTHON_VERSION
USER root

# L'index de base est épinglé. Récupérer les correctifs signés de Wolfi à la reconstruction.
RUN apk --no-cache upgrade && \
    apk add --no-cache "python-${PYTHON_VERSION}" ca-certificates-bundle tini libmagic libstdc++ libgomp

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# ---- Construction. Le venv livré ne contient ni pip ni les outils de compilation. ----
FROM base AS builder
ARG BIOCYBE_EXTRAS=""
RUN apk add --no-cache build-base linux-headers libmagic-dev libffi-dev \
    "python-${PYTHON_VERSION}-dev" "py${PYTHON_VERSION}-pip"
WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/
RUN python${PYTHON_VERSION} -m venv --without-pip /opt/biocybe && \
    python${PYTHON_VERSION} -m pip --python /opt/biocybe install --no-cache-dir ".${BIOCYBE_EXTRAS:+[${BIOCYBE_EXTRAS}]}" && \
    python${PYTHON_VERSION} -m pip --python /opt/biocybe check && \
    /opt/biocybe/bin/biocybe --help > /dev/null && \
    /opt/biocybe/bin/biocybe scan --help > /dev/null

# ---- Exécution. Conserver les métadonnées APK et Python pour l'inventaire. ----
FROM base AS runtime
# Métadonnées OCI : provenance, corrélation SBOM, traçabilité supply-chain.
# Remplies dynamiquement au build via --build-arg si besoin (CI).
ARG BIOCYBE_VERSION=0.2
ARG BUILD_DATE
ARG VCS_REF
LABEL org.opencontainers.image.title="BioCybe" \
      org.opencontainers.image.description="Système de cyberdéfense bio-inspiré, modulaire et explicable" \
      org.opencontainers.image.url="https://github.com/servais1983/biocybe" \
      org.opencontainers.image.source="https://github.com/servais1983/biocybe" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="BioCybe" \
      org.opencontainers.image.version="${BIOCYBE_VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.revision="${VCS_REF}"

ENV PATH="/opt/biocybe/bin:$PATH" \
    VIRTUAL_ENV="/opt/biocybe" \
    HOME="/home/biocybe"

RUN addgroup -g 10001 biocybe && \
    adduser -D -u 10001 -G biocybe -h /home/biocybe biocybe && \
    mkdir -p /home/biocybe/db/signatures/yara /home/biocybe/quarantine /home/biocybe/logs && \
    chown -R 10001:10001 /home/biocybe

COPY --from=builder /opt/biocybe /opt/biocybe
COPY docker/healthcheck.py /opt/biocybe/healthcheck.py
COPY config/ /home/biocybe/config/
COPY rules/ /home/biocybe/rules/

WORKDIR /home/biocybe
USER biocybe
RUN cp rules/yara/*.yar db/signatures/yara/ && \
    BIOCYBE_LOG_FILE="" biocybe intel rules build-cache --skip-sync
VOLUME ["/home/biocybe/quarantine", "/home/biocybe/db", "/home/biocybe/logs"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD ["python", "/opt/biocybe/healthcheck.py"]
ENTRYPOINT ["tini", "--", "biocybe"]
CMD ["--help"]
