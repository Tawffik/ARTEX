# ARTEX codespace image.
#
# The Go toolchain is deliberately absent: it costs 3.4 GB of storage and every
# rebuild burns codespace compute we would rather spend on runs. The binary is
# built elsewhere (scripts/build-release.sh) and shipped in as dist/artex-linux-amd64.
FROM mcr.microsoft.com/devcontainers/base:ubuntu-24.04

RUN apt-get update && export DEBIAN_FRONTEND=noninteractive \
 && apt-get install -y --no-install-recommends \
      postgresql postgresql-client python3 python3-venv python3-pip \
      ffuf sqlmap jq curl ca-certificates git \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

# Node is needed only by the MCP browser server (playwright-mcp).
RUN curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
 && apt-get install -y --no-install-recommends nodejs \
 && npm install -g @playwright/mcp \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

# Prebuilt ARTEX binary. If dist/artex-linux-amd64 is absent the image still
# builds; deploy/codespace/post-create.sh reports the gap instead of guessing.
COPY dist/ /tmp/dist/
RUN if [ -f /tmp/dist/artex-linux-amd64 ]; then install -m 0755 /tmp/dist/artex-linux-amd64 /usr/local/bin/artex; \
    else echo "no prebuilt binary in dist/ - run scripts/build-release.sh"; fi

ENV ARTEX_SKILL_DIR=/workspaces/ARTEX/skills
WORKDIR /workspaces/ARTEX
