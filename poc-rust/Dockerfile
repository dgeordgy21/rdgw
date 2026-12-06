FROM rust:1-slim-bookworm AS builder

WORKDIR /build

COPY Cargo.toml ./
COPY src ./src

RUN cargo build --release

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /build/target/release/rdgw-rs-poc /usr/local/bin/rdgw-rs-poc

EXPOSE 13389

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/rdgw-rs-poc"]
