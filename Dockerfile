# syntax=docker/dockerfile:1.7

FROM rust:1.97.1-bookworm AS build
WORKDIR /usr/local/src/sourcing-cve
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=sourcing-cve-target,target=/usr/local/src/sourcing-cve/target \
    cargo build --release --locked -p sourcing-cve \
    && install -m 0755 target/release/sourcing-cve /usr/local/bin/sourcing-cve

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /usr/local/bin/sourcing-cve /usr/local/bin/sourcing-cve
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/sourcing-cve"]
