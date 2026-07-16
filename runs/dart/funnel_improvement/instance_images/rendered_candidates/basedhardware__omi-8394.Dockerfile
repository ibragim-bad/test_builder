FROM --platform=linux/amd64 cr.eu-north1.nebius.cloud/e00e1t12ba6sp9r5xh/swe-agent-envs/dart_base:v2026-07-02-dart-rebench AS base





FROM --platform=linux/amd64 base AS basedhardware__omi-8394



RUN <<-DOCKER_RUN_EOF
    set -eux;
    git clone -o origin https://github.com/BasedHardware/omi /omi;
    chmod -R 777 /omi;
    cd /omi;
    git reset --hard 2b25e5cbb5eb0d19ecb7f16bd7f028f3912e456b;
    cat > /tmp/papyrax_install_1.sh <<'PAPYRAX_INSTALL_CMD_1'
export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH="$PUB_CACHE/bin:$PATH"; cd app && flutter --suppress-analytics pub get
PAPYRAX_INSTALL_CMD_1
    sh -ux /tmp/papyrax_install_1.sh || true;
    rm -f /tmp/papyrax_install_1.sh;
    # Keep only the checked-out commit and remove refs/history that can point
    # to newer commits.
    git checkout --detach 2b25e5cbb5eb0d19ecb7f16bd7f028f3912e456b;
    for r in $(git remote); do
        git remote remove "$r";
    done;
    git for-each-ref --format='delete %(refname)' refs/heads refs/remotes refs/tags | git update-ref --stdin;
    git reflog expire --expire=now --expire-unreachable=now --all;
    git gc --prune=now;
DOCKER_RUN_EOF

WORKDIR /omi



