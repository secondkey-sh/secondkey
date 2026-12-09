FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server openssh-client procps ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && ln -s /opt/secondkey/secondkey /usr/local/bin/secondkey
CMD ["sleep", "infinity"]
