# syntax=docker/dockerfile:1
FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY crates ./crates
RUN cargo build --release --locked -p tahsilat-server && mkdir -p /data

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/tahsilat-server /usr/local/bin/tahsilat-server
# A writable home for the SQLite database; a named volume mounted here starts
# with this ownership, so the nonroot user can write to it.
COPY --from=build --chown=nonroot:nonroot /data /var/lib/tahsilat
EXPOSE 8080
# Distroless has no shell or curl; the binary checks /readyz itself.
# Set TAHSILAT_LISTEN if you change `listen`.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/tahsilat-server", "--healthcheck"]
ENTRYPOINT ["/usr/local/bin/tahsilat-server"]
# No config needed to try it: a demo shop on the mock provider.
# For real use: docker run -v $PWD/tahsilat.toml:/etc/tahsilat.toml ... --config /etc/tahsilat.toml
CMD ["--demo"]
