FROM rust:1.85-slim AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY explorer ./explorer
RUN cargo build --release

FROM debian:bookworm-slim
COPY --from=builder /app/target/release/quanta-dag /usr/local/bin/quanta-dag
EXPOSE 8545 9000
ENTRYPOINT ["/usr/local/bin/quanta-dag"]
