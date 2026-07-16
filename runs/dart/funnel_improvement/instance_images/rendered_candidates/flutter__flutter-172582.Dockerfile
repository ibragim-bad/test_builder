FROM --platform=linux/amd64 cr.eu-north1.nebius.cloud/e00e1t12ba6sp9r5xh/swe-agent-envs/dart_base:v2026-07-02-dart-rebench AS base





FROM --platform=linux/amd64 base AS flutter__flutter-172582



RUN <<-DOCKER_RUN_EOF
    set -eux;
    git clone -o origin https://github.com/flutter/flutter /flutter;
    chmod -R 777 /flutter;
    cd /flutter;
    git reset --hard be9526fbaaaab9474e95d196b70c41297eeda2d0;
    cat > /tmp/papyrax_install_1.sh <<'PAPYRAX_INSTALL_CMD_1'
export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH="$PUB_CACHE/bin:$PATH"; cd packages/flutter_tools && dart pub get
PAPYRAX_INSTALL_CMD_1
    sh -ux /tmp/papyrax_install_1.sh || true;
    rm -f /tmp/papyrax_install_1.sh;
    # Keep only the checked-out commit and remove refs/history that can point
    # to newer commits.
    git checkout --detach be9526fbaaaab9474e95d196b70c41297eeda2d0;
    for r in $(git remote); do
        git remote remove "$r";
    done;
    git for-each-ref --format='delete %(refname)' refs/heads refs/remotes refs/tags | git update-ref --stdin;
    git reflog expire --expire=now --expire-unreachable=now --all;
    git gc --prune=now;
DOCKER_RUN_EOF

WORKDIR /flutter



