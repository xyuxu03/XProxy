# Multi-stage build for the XProxy Rust binary.
#
# The builder uses Alpine's native musl target so the resulting binary is fully
# static. The runtime image only needs curl for the E2E assertions.
ARG RUST_IMAGE=rust:1.100-alpine
FROM ${RUST_IMAGE} AS build

RUN apk add --no-cache musl-dev
RUN mkdir -p /usr/local/cargo && \
    printf '%s\n' \
      '[source.crates-io]' \
      'replace-with = "rsproxy-sparse"' \
      '' \
      '[source.rsproxy-sparse]' \
      'registry = "sparse+https://rsproxy.cn/index/"' \
      '' \
      '[net]' \
      'git-fetch-with-cli = true' \
      > /usr/local/cargo/config.toml

WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
RUN cargo build --release

FROM alpine:3.20
RUN apk add --no-cache curl ca-certificates
COPY --from=build /src/target/release/xproxy /usr/local/bin/xproxy
ENTRYPOINT ["/usr/local/bin/xproxy"]
