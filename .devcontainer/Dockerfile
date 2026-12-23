FROM golang:1.24-bookworm

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    jq \
    python3 \
    python-is-python3 \
    shellcheck \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspaces/delivery-gate
