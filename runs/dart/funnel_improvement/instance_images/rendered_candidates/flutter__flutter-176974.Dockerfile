FROM --platform=linux/amd64 cr.eu-north1.nebius.cloud/e00e1t12ba6sp9r5xh/swe-agent-envs/dart_base:v2026-07-02-dart-rebench AS base





FROM --platform=linux/amd64 base AS flutter__flutter-176974



RUN <<-DOCKER_RUN_EOF
    set -eux;
    git clone -o origin https://github.com/flutter/flutter /flutter;
    chmod -R 777 /flutter;
    cd /flutter;
    git reset --hard c56b18f3a48c41b806cba710cbac5373cdd146a4;
    cat > /tmp/papyrax_install_1.sh <<'PAPYRAX_INSTALL_CMD_1'
export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH="$PUB_CACHE/bin:$PATH"; cd /flutter && ./bin/flutter --suppress-analytics --version
PAPYRAX_INSTALL_CMD_1
    sh -ux /tmp/papyrax_install_1.sh || true;
    rm -f /tmp/papyrax_install_1.sh;
    cat > /tmp/papyrax_install_2.sh <<'PAPYRAX_INSTALL_CMD_2'
export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH="$PUB_CACHE/bin:$PATH"; cd /flutter/engine/src/flutter/lib/web_ui && ../../../../../bin/cache/dart-sdk/bin/dart pub get
PAPYRAX_INSTALL_CMD_2
    sh -ux /tmp/papyrax_install_2.sh || true;
    rm -f /tmp/papyrax_install_2.sh;
    cat > /tmp/papyrax_install_3.sh <<'PAPYRAX_INSTALL_CMD_3'
export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH="$PUB_CACHE/bin:$PATH"; cd /flutter/packages/flutter && ../../bin/flutter --suppress-analytics pub get
PAPYRAX_INSTALL_CMD_3
    sh -ux /tmp/papyrax_install_3.sh || true;
    rm -f /tmp/papyrax_install_3.sh;
    cat > /tmp/papyrax_install_4.sh <<'PAPYRAX_INSTALL_CMD_4'
printf '%s\n' '#!/bin/sh' 'exec /usr/bin/google-chrome --no-sandbox "$@"' > /workspace/chrome-no-sandbox && chmod +x /workspace/chrome-no-sandbox
PAPYRAX_INSTALL_CMD_4
    sh -ux /tmp/papyrax_install_4.sh || true;
    rm -f /tmp/papyrax_install_4.sh;
    # Keep only the checked-out commit and remove refs/history that can point
    # to newer commits.
    git checkout --detach c56b18f3a48c41b806cba710cbac5373cdd146a4;
    for r in $(git remote); do
        git remote remove "$r";
    done;
    git for-each-ref --format='delete %(refname)' refs/heads refs/remotes refs/tags | git update-ref --stdin;
    git reflog expire --expire=now --expire-unreachable=now --all;
    git gc --prune=now;
DOCKER_RUN_EOF

WORKDIR /flutter



