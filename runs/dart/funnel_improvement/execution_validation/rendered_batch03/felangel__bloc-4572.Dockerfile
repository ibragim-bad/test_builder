# {
#   "base_image_name": "dart_base:v2026-07-02-dart-rebench",
#   "build": [],
#   "docker_specs": null,
#   "install": [
#     "mkdir -p /workspace/rebench \u0026\u0026 ln -sfnT /bloc /workspace/rebench/bloc \u0026\u0026 export HOME=/workspace \u0026\u0026 cd /workspace/rebench/bloc/packages/bloc \u0026\u0026 dart pub get",
#     "export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH=\"$PUB_CACHE/bin:$PATH\"; cd packages/bloc_lint \u0026\u0026 dart pub get"
#   ],
#   "log_parser": "parse_log_dart_v3",
#   "test_cmd": "export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH=\"$PUB_CACHE/bin:$PATH\"; status=0; (cd packages/bloc_lint \u0026\u0026 dart test --no-color --reporter expanded test/src/rules/avoid_build_context_extensions_test.dart test/src/rules/avoid_public_fields_test.dart) || status=$?; exit $status"
# }
FROM --platform=linux/amd64 cr.eu-north1.nebius.cloud/e00e1t12ba6sp9r5xh/swe-agent-envs/dart_base:v2026-07-02-dart-rebench AS base

# Install miniconda

ENV LANG=C.UTF-8 LC_ALL=C.UTF-8
ENV PATH=/opt/conda/bin:$PATH

RUN apt-get update --fix-missing && \
    apt-get install -y bzip2 ca-certificates wget git && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

RUN wget --quiet https://repo.anaconda.com/miniconda/Miniconda3-py312_24.7.1-0-Linux-x86_64.sh -O ~/miniconda.sh && \
    /bin/bash ~/miniconda.sh -b -p /opt/conda && \
    rm ~/miniconda.sh && \
    /opt/conda/bin/conda clean -tip && \
    ln -s /opt/conda/etc/profile.d/conda.sh /etc/profile.d/conda.sh && \
    echo ". /opt/conda/etc/profile.d/conda.sh" >> ~/.bashrc

COPY swebench_matterhorn_repo.tar.gz /
COPY swebench_matterhorn_env.tar.gz /

RUN mkdir -p /swebench_matterhorn \
    && tar -xzf /swebench_matterhorn_repo.tar.gz -C /swebench_matterhorn \
    && rm /swebench_matterhorn_repo.tar.gz \
    && mkdir -p /opt/conda/envs/swebench_matterhorn \
    && tar -xzf /swebench_matterhorn_env.tar.gz -C /opt/conda/envs/swebench_matterhorn \
    && rm /swebench_matterhorn_env.tar.gz \
    && /opt/conda/envs/swebench_matterhorn/bin/conda-unpack

# This configures swebench_matterhorn to generate scripts w/o `conda activate <project_env>`
ENV NO_CONDA=1



FROM --platform=linux/amd64 base AS felangel__bloc-4572

# Reset PATH to prioritize system Python over conda
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/conda/bin:$PATH


RUN <<-DOCKER_RUN_EOF
    set -eux;
    git clone -o origin https://github.com/felangel/bloc /bloc;
    chmod -R 777 /bloc;
    cd /bloc;
    git reset --hard e24c55e11c643451c4c0a1a7a58e49d71184d07e;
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
    git checkout --detach e24c55e11c643451c4c0a1a7a58e49d71184d07e;
    for r in $(git remote); do
        git remote remove "$r";
    done;
    git for-each-ref --format='delete %(refname)' refs/heads refs/remotes refs/tags | git update-ref --stdin;
    git reflog expire --expire=now --expire-unreachable=now --all;
    git gc --prune=now;
DOCKER_RUN_EOF

WORKDIR /bloc


COPY instances/felangel__bloc-4572.json /swebench_matterhorn/swebench_instance.json
