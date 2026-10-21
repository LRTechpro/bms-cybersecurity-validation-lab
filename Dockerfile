# =============================================================================
# BMS Cybersecurity Validation Lab - container image
#
# Two-stage build. Stage 1 collects the Python dependencies as wheels; stage 2
# installs those wheels into a clean base. Build tooling never reaches the
# final image, which keeps it smaller and removes utilities an attacker could
# otherwise use after a compromise.
#
# SECURITY DECISIONS AND WHY
# --------------------------
#   Non-root user        A container process running as root that escapes its
#                        namespace is root on the host. This image creates
#                        UID 10001 and runs as that user.
#   No secrets in image  No keys or certificates are COPYed in, and
#                        .dockerignore blocks *.pem / *.key so they cannot
#                        arrive by accident. Deleting a secret in a later
#                        layer does NOT remove it from an earlier one, so the
#                        only safe approach is never to add it.
#   No shell utilities   The health check uses the Python interpreter that is
#                        already present rather than installing curl. One
#                        fewer package is one fewer thing to patch, and it
#                        denies a useful tool to anyone who gets a shell.
#   Minimal dependencies requirements.txt only -- no pytest, no compilers.
#   Writable evidence    The app writes only to /evidence, a mounted volume.
#                        Everything else can be mounted read-only.
#
# BUILD:  docker build -t bms-validation-lab:1.0 .
# RUN:    docker run --rm -p 8085:8080 -v bms_evidence:/evidence bms-validation-lab:1.0
# =============================================================================

# -----------------------------------------------------------------------------
# Stage 1: collect dependencies as wheels
# -----------------------------------------------------------------------------
# For a reproducible release build, pin the base by digest instead of tag:
#   FROM python:3.13-slim-bookworm@sha256:<digest> AS builder
# Tags move; digests do not.
FROM python:3.13-slim-bookworm AS builder

# Build toolchain, needed only if a dependency has no prebuilt wheel for this
# platform. On x86_64 and arm64 all three runtime dependencies ship manylinux
# wheels, so nothing is normally compiled -- this is a fallback that keeps the
# build working on less common architectures.
#
# These packages are deliberately NOT version-pinned. Debian removes superseded
# package versions from its mirrors at each point release, so an exact pin like
# "gcc=4:12.2.0-3" turns into a hard build failure the moment that version is
# rotated out. Since nothing from this stage reaches the runtime image, the
# reproducibility gained by pinning here does not justify that fragility.
RUN apt-get update \
    && apt-get install --no-install-recommends --yes \
        gcc \
        python3-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

COPY requirements.txt .

RUN python -m pip install --no-cache-dir --upgrade pip \
    && python -m pip wheel --no-cache-dir --wheel-dir /build/wheels -r requirements.txt

# -----------------------------------------------------------------------------
# Stage 2: runtime image
# -----------------------------------------------------------------------------
FROM python:3.13-slim-bookworm AS runtime

# PYTHONDONTWRITEBYTECODE  no .pyc files, so a read-only root filesystem works
# PYTHONUNBUFFERED         logs appear immediately instead of being buffered
# PIP_NO_CACHE_DIR         no pip cache baked into the image layer
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app

# Unprivileged user and group. A fixed high UID avoids colliding with host
# users and makes the Kubernetes runAsUser value predictable.
RUN groupadd --gid 10001 bmsapp \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin bmsapp

WORKDIR /app

# Install from the wheels built in stage 1. --no-index guarantees pip does not
# reach the network here: everything installed comes from the vetted wheel set.
COPY --from=builder /build/wheels /tmp/wheels
COPY requirements.txt .
RUN python -m pip install --no-cache-dir --no-index --find-links=/tmp/wheels -r requirements.txt \
    && rm -rf /tmp/wheels

# Application code. .dockerignore keeps tests, git history, screenshots, and
# any key material out of this layer.
COPY --chown=bmsapp:bmsapp bms_security_lab/ /app/bms_security_lab/

# /evidence is the only path the application writes to. Declared as a volume so
# campaign evidence survives the container being replaced.
RUN mkdir -p /evidence && chown -R bmsapp:bmsapp /evidence
VOLUME ["/evidence"]

ENV BMS_EVIDENCE_DIR=/evidence

# Drop privileges. Everything after this line runs unprivileged.
USER 10001:10001

EXPOSE 8080

# Health check using the interpreter already in the image, so no extra package
# is required. Exits non-zero on any non-200 response or connection failure,
# which is what Docker needs to mark the container unhealthy.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import sys,urllib.request;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/api/health',timeout=4).status==200 else 1)"]

# Gunicorn, not the Flask development server.
#   --workers 2        enough for a dashboard; keeps memory predictable
#   --timeout 300      a campaign run is synchronous; this leaves headroom on
#                      a slow or CPU-throttled host
#   --access-logfile - logs to stdout so `docker logs` and kubectl see them
CMD ["gunicorn", \
     "--bind", "0.0.0.0:8080", \
     "--workers", "2", \
     "--timeout", "300", \
     "--access-logfile", "-", \
     "--error-logfile", "-", \
     "bms_security_lab.web.app:app"]
