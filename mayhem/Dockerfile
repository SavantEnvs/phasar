# syntax=docker/dockerfile:1.7
# Commit image for PhASAR (C++20 static analysis over LLVM IR), on the org base.
# Build from the repo root: docker build -f mayhem/Dockerfile .
# (mayhem/Dockerfile.dockerignore replaces upstream's whitelist .dockerignore for this build,
#  so the full repo incl. .git lands in /mayhem.)
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
ARG SOURCE_DATE_EPOCH
ARG SANITIZER_FLAGS
ARG COVERAGE_FLAGS=
ARG MAYHEM_JOBS=

# LLVM 17 (upstream supports 16/17; LLVM 19 hits an unguarded API break in LLVMIRToSrc.cpp) + cmake/ninja.
USER root
RUN [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ; \
    apt-get update && apt-get install -yq --no-install-recommends \
        llvm-17-dev zlib1g-dev libzstd-dev libedit-dev libxml2-dev cmake ninja-build \
 && rm -rf /var/lib/apt/lists/*

# Upstream's git submodules (external/json, external/json-schema-validator, external/CRoaring),
# pinned to the commits the tree records; build.sh copies them into external/ (gitignored) offline.
RUN set -e; fetch() { d=/opt/toolchains/deps/$1; mkdir -p "$d/src"; \
      curl -fsSL -o /tmp/dep.tgz "https://github.com/$2/archive/$3.tar.gz"; \
      echo "$4  /tmp/dep.tgz" | sha256sum -c -; \
      tar -xzf /tmp/dep.tgz --strip-components=1 -C "$d/src"; rm -f /tmp/dep.tgz; chmod -R a+rX "$d"; }; \
    fetch json-098eebd nlohmann/json 098eebd412883ccb9d1a26523758e5ec457f58e0 fed230523c270bc4ce03a51b45ef2b1d3ebf0c930fc55bae7978b227e7cf26ca; \
    fetch json-schema-validator-9abddfa pboettch/json-schema-validator 9abddfa905bb4889cc4ae55f87adcaa71dd3bc23 bbdd12b7bb6a37d02eca0e231d0939f478138d0879cd036649ecde177427d120; \
    fetch CRoaring-d39b6c4 fabianbs96/CRoaring d39b6c4be88deefc4c4bfc8171571b30902052e9 2a362eeded0d7900dbe388c40337cda8028c37b2ff333c81b27c9bcd29ececcb

USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
