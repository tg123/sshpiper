# Demo server for wrap-sshd.sh: an old OpenSSH (9.2p1, Debian bookworm) sshd
# with sshpiperd wrapping it in the same container. Build from the repo root:
#   docker compose -f examples/mldsa-sshd-wrapper/docker-compose.yml build
FROM docker.io/golang:1.27-bookworm AS build
ENV CGO_ENABLED=0
RUN \
  --mount=target=/src,type=bind,source=. \
  --mount=type=cache,target=/root/.cache/go-build \
  --mount=type=cache,target=/go/pkg/mod \
  cd /src/cmd/sshpiperd && go build -o /out/sshpiperd . && \
  cd /src && go build -tags full -o /out/plugins/yaml ./plugin/yaml

FROM docker.io/debian:bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash -p '*' alice
COPY --from=build /out/ /usr/local/bin/
COPY examples/mldsa-sshd-wrapper/wrap-sshd.sh examples/mldsa-sshd-wrapper/demo-server.sh /usr/local/bin/
EXPOSE 2222
ENTRYPOINT ["/bin/sh", "/usr/local/bin/demo-server.sh"]