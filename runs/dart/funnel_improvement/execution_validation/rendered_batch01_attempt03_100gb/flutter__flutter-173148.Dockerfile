# {
#   "base_image_name": "dart_base:v2026-07-02-dart-rebench",
#   "build": [],
#   "docker_specs": null,
#   "install": [
#     "export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH=\"$PUB_CACHE/bin:$PATH\"; cd /flutter \u0026\u0026 ./bin/flutter --suppress-analytics --version",
#     "export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH=\"$PUB_CACHE/bin:$PATH\"; cd /flutter/packages/flutter \u0026\u0026 ../../bin/flutter --suppress-analytics pub get"
#   ],
#   "log_parser": "parse_log_dart_v3",
#   "test_cmd": "export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH=\"$PUB_CACHE/bin:$PATH\"; status=0; (cd /flutter \u0026\u0026 ./bin/flutter --suppress-analytics test --no-color --reporter expanded packages/flutter/test/cupertino/tab_test.dart packages/flutter/test/material/app_test.dart packages/flutter/test/widgets/framework_test.dart packages/flutter/test/widgets/memory_allocations_test.dart packages/flutter/test/widgets/navigator_restoration_test.dart packages/flutter/test/widgets/tree_shape_test.dart) packages/flutter/|| packages/flutter/status=$?; packages/flutter/(flutter packages/flutter/--suppress-analytics packages/flutter/test packages/flutter/--no-color packages/flutter/--reporter packages/flutter/expanded packages/flutter/packages/flutter/test_release/widgets/memory_allocations_test.dart) || status=$?; exit $status"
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



FROM --platform=linux/amd64 base AS flutter__flutter-173148

# Reset PATH to prioritize system Python over conda
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/conda/bin:$PATH


RUN <<-DOCKER_RUN_EOF
    set -eux;
    git clone -o origin https://github.com/flutter/flutter /flutter;
    chmod -R 777 /flutter;
    cd /flutter;
    git reset --hard f3759d05d4f3fdb22e32edd5c0412e8cd455cd8c;
    cat > /tmp/papyrax_install_1.sh <<'PAPYRAX_INSTALL_CMD_1'
export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH="$PUB_CACHE/bin:$PATH"; cd /flutter && ./bin/flutter --suppress-analytics --version
PAPYRAX_INSTALL_CMD_1
    sh -ux /tmp/papyrax_install_1.sh || true;
    rm -f /tmp/papyrax_install_1.sh;
    cat > /tmp/papyrax_install_2.sh <<'PAPYRAX_INSTALL_CMD_2'
export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH="$PUB_CACHE/bin:$PATH"; cd /flutter/packages/flutter && ../../bin/flutter --suppress-analytics pub get
PAPYRAX_INSTALL_CMD_2
    sh -ux /tmp/papyrax_install_2.sh || true;
    rm -f /tmp/papyrax_install_2.sh;
    # Keep only the checked-out commit and remove refs/history that can point
    # to newer commits.
    git checkout --detach f3759d05d4f3fdb22e32edd5c0412e8cd455cd8c;
    for r in $(git remote); do
        git remote remove "$r";
    done;
    git for-each-ref --format='delete %(refname)' refs/heads refs/remotes refs/tags | git update-ref --stdin;
    git reflog expire --expire=now --expire-unreachable=now --all;
    git gc --prune=now;
DOCKER_RUN_EOF

WORKDIR /flutter


COPY instances/flutter__flutter-173148.json /swebench_matterhorn/swebench_instance.json
