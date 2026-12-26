# Hardened non-root Node.js 22 container image for Universal AI JS Sandbox (Layer 2 OS isolation).
# Layer 1 (Node --permission + --disallow-code-generation-from-strings + node:vm) still runs inside.
FROM node:22.24.0-bookworm-slim

ENV NODE_ENV=production \
    NODE_OPTIONS="" \
    HOME=/nonexistent

WORKDIR /opt/sandbox

COPY runner.cjs /opt/sandbox/runner.cjs

# Remove package managers and minimize shell/binary surface; enforce non-root immutable permissions.
RUN chmod 0555 /opt/sandbox \
    && chmod 0444 /opt/sandbox/runner.cjs \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx \
    && rm -rf /usr/local/lib/node_modules/corepack /usr/local/bin/corepack \
    && rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*

# Strictly run under unprivileged non-root UID/GID 65532 (nobody/nogroup style isolated identity)
USER 65532:65532

ENTRYPOINT ["/usr/local/bin/node", "--permission", "--allow-fs-read=/opt/sandbox/runner.cjs", "--disallow-code-generation-from-strings", "--max-old-space-size=128", "/opt/sandbox/runner.cjs"]
