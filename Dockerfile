# The ulat tools, each in an image of its own: build one with --target.
#   docker build --target ulat-afpd -t ulat-afpd .
#   docker build --target ulat-macipd -t ulat-macipd .
#   docker build --target ulat-lwd -t ulat-lwd .
# Static (musl) binaries; afpd and macipd run in an image with nothing else, lwd beside
# Ghostscript. The build runs the tests first.
#
# Each runs as the user appletalk (548:548), not root. The binary carries the
# capabilities it needs as file capabilities, so the container must still allow them
# (--cap-add) and its state folder must belong to 548.
FROM rust:1.100-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS build
RUN apt-get -o Acquire::Retries=3 update \
 && apt-get -o Acquire::Retries=3 install -y --no-install-recommends libcap2-bin \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY ulat ./ulat
COPY tools ./tools
COPY conf ./conf
COPY ppd ./ppd
RUN target="$(uname -m)-unknown-linux-musl" \
 && rustup target add "$target" \
 && cargo test --release --target "$target" \
 && cargo build --release --target "$target" --bins \
 && mkdir /out && cp "target/$target/release/ulat-afpd" "target/$target/release/ulat-macipd" \
                     "target/$target/release/ulat-lwd" /out/
# A root for each image: the user, and the binary with its capabilities
RUN for t in afpd macipd; do \
      mkdir -p "/root-$t/etc" \
      && echo 'appletalk:x:548:548:AppleTalk:/:/sbin/nologin' > "/root-$t/etc/passwd" \
      && echo 'appletalk:x:548:' > "/root-$t/etc/group"; \
    done \
 && cp /out/ulat-afpd /root-afpd/ulat-afpd \
 && setcap cap_net_raw=ep /root-afpd/ulat-afpd \
 && cp /out/ulat-macipd /root-macipd/ulat-macipd \
 && setcap cap_net_raw,cap_net_admin=ep /root-macipd/ulat-macipd \
 && setcap cap_net_raw=ep /out/ulat-lwd

# An AppleShare server. EtherTalk needs CAP_NET_RAW, for example:
#   docker run --cap-drop ALL --cap-add NET_RAW -v /etc/ulat:/etc/ulat:ro \
#     -v /srv/files:/srv/files:ro -v /var/lib/ulat/afpd:/var/lib/ulat/afpd ulat-afpd
FROM scratch AS ulat-afpd
COPY --from=build /root-afpd/ /
USER 548:548
ENTRYPOINT ["/ulat-afpd"]

# A MacIP gateway: CAP_NET_RAW (packet and raw IP sockets) and CAP_NET_ADMIN (neighbour
# entries), for example:
#   docker run --network host --cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN \
#     -v /etc/ulat:/etc/ulat:ro -v /var/lib/ulat/macipd:/var/lib/ulat/macipd ulat-macipd
FROM scratch AS ulat-macipd
COPY --from=build /root-macipd/ /
USER 548:548
ENTRYPOINT ["/ulat-macipd"]

# A LaserWriter that makes PDFs, with Ghostscript. EtherTalk needs CAP_NET_RAW.
# Ghostscript runs as the same user ([ghostscript] user stays unset in here).
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS ulat-lwd
RUN apt-get -o Acquire::Retries=3 update \
 && apt-get -o Acquire::Retries=3 install -y --no-install-recommends ghostscript fonts-urw-base35 tzdata \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 548 appletalk \
 && useradd --system --uid 548 --gid 548 --home-dir / --shell /usr/sbin/nologin appletalk
COPY --from=build /out/ulat-lwd /usr/local/bin/ulat-lwd
COPY conf/lwd.conf /etc/ulat/lwd.conf
USER 548:548
ENTRYPOINT ["/usr/local/bin/ulat-lwd"]
