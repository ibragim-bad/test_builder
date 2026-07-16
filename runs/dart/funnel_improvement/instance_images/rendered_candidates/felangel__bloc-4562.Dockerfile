FROM --platform=linux/amd64 cr.eu-north1.nebius.cloud/e00e1t12ba6sp9r5xh/swe-agent-envs/dart_base:v2026-07-02-dart-rebench AS base





FROM --platform=linux/amd64 base AS felangel__bloc-4562



RUN <<-DOCKER_RUN_EOF
    set -eux;
    git clone -o origin https://github.com/felangel/bloc /bloc;
    chmod -R 777 /bloc;
    cd /bloc;
    git reset --hard 0c7e8c8ddb89e920eb3f9e27500a676d9f3733b5;
    cat > /tmp/papyrax_install_1.sh <<'PAPYRAX_INSTALL_CMD_1'
mkdir -p /workspace/rebench && ln -sfnT /bloc /workspace/rebench/bloc && export HOME=/workspace && cd /workspace/rebench/bloc/packages/bloc && dart pub get
PAPYRAX_INSTALL_CMD_1
    sh -ux /tmp/papyrax_install_1.sh || true;
    rm -f /tmp/papyrax_install_1.sh;
    cat > /tmp/papyrax_install_2.sh <<'PAPYRAX_INSTALL_CMD_2'
export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH="$PUB_CACHE/bin:$PATH"; cd packages/bloc_lint && dart pub get
PAPYRAX_INSTALL_CMD_2
    sh -ux /tmp/papyrax_install_2.sh || true;
    rm -f /tmp/papyrax_install_2.sh;
    # Keep only the checked-out commit and remove refs/history that can point
    # to newer commits.
    git checkout --detach 0c7e8c8ddb89e920eb3f9e27500a676d9f3733b5;
    for r in $(git remote); do
        git remote remove "$r";
    done;
    git for-each-ref --format='delete %(refname)' refs/heads refs/remotes refs/tags | git update-ref --stdin;
    git reflog expire --expire=now --expire-unreachable=now --all;
    git gc --prune=now;
DOCKER_RUN_EOF

WORKDIR /bloc



