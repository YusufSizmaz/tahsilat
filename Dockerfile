# syntax=docker/dockerfile:1
FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY crates ./crates
RUN cargo build --release --locked -p tahsilat-server

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/tahsilat-server /usr/local/bin/tahsilat-server
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/tahsilat-server"]
# No config needed to try it: a demo shop on the mock provider.
# For real use: docker run -v $PWD/tahsilat.toml:/etc/tahsilat.toml ... --config /etc/tahsilat.toml
CMD ["--demo"]
