# Hardened non-root sandbox image for The Local-First Illusion (TM-LFI-001)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/auditor

# Create unprivileged auditor user (UID/GID 10001)
RUN groupadd --gid 10001 auditor \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin auditor

WORKDIR /opt/lfi
COPY --chown=10001:10001 src/ /opt/lfi/src/

USER 10001:10001
ENV PYTHONPATH=/opt/lfi/src

# Default safe offline command (override with target tool harness in Phase 3/4)
CMD ["python", "-c", "import lfi_core; print('LFI_SANDBOX_READY', lfi_core.__version__)"]
