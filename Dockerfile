# syntax=docker/dockerfile:1.7

# Packages the Linux installer archive made by `xtask package` (installer-package/);
# nothing is compiled here. The archive bundles its runtime libraries in graphit-runtime/,
# so the base only supplies glibc, CA certificates and the Vulkan loader. Without a Vulkan
# driver in the container (the NVIDIA Container Toolkit mounts one; Mesa needs
# mesa-vulkan-drivers and /dev/dri) local models run on the CPU. Debian 13 (trixie, glibc
# 2.41) runs releases built on Ubuntu 24.04 (glibc 2.39), the release CI runner.
ARG BASE_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

FROM ${BASE_IMAGE} AS package
ADD installer-package/graphit-broker-linux-amd64.tar.xz /package/

FROM ${BASE_IMAGE}
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libvulkan1 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 graphit \
    && useradd --uid 10001 --gid graphit --home-dir /home/graphit --create-home --shell /usr/sbin/nologin graphit \
    && install -d -o graphit -g graphit -m 0700 /home/graphit/.graphit /home/graphit/.graphit/broker

# Keep the release layout: the executable next to its graphit-runtime/ directory.
COPY --from=package /package/graphit-broker-linux-amd64/ /usr/local/bin/
COPY --chmod=0755 docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

ENV GRAPHIT_GLOBAL_DIR=/home/graphit/.graphit \
    GRAPHIT_BROKER_CONFIG=/home/graphit/.graphit/broker/config.yaml \
    GRAPHIT_BROKER_HEALTHCHECK_URL=http://127.0.0.1:8080/healthz

WORKDIR /home/graphit/.graphit/broker
USER graphit:graphit
EXPOSE 8080
VOLUME ["/home/graphit/.graphit/broker"]
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 \
    CMD env -u GRAPHIT_BROKER_CONFIG /usr/local/bin/graphit-broker healthcheck --url "$GRAPHIT_BROKER_HEALTHCHECK_URL"
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
