# Images for trying Repsheet:
#
#   docker build --target valkey -t repsheet-valkey .
#   docker build --target nginx  -t repsheet-nginx  .
#   docker build --target admin  -t repsheet-admin  .
#   docker build --target collector    -t repsheet-collector    .
#   docker build --target status-codes -t repsheet-status-codes .
#   docker build --target bad-requests -t repsheet-bad-requests .
#   docker build --target feeds        -t repsheet-feeds        .
#
# or use examples/docker-compose.yml. Modules are built inside the official
# images they run in, so they match that nginx and Valkey exactly.

ARG NGINX_VERSION=1.30.6
ARG VALKEY_VERSION=9.1.3
ARG HIREDIS_VERSION=1.5.0

# --------------------------------------------------------------------------
FROM valkey/valkey:${VALKEY_VERSION} AS valkey-build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*
COPY common /src/common
COPY redis /src/redis
RUN make -C /src/redis clean all

FROM valkey/valkey:${VALKEY_VERSION} AS valkey
COPY --from=valkey-build /src/redis/repsheet.so /usr/local/lib/repsheet.so
CMD ["valkey-server", "--loadmodule", "/usr/local/lib/repsheet.so"]

# --------------------------------------------------------------------------
FROM nginx:${NGINX_VERSION} AS nginx-build
ARG NGINX_VERSION
ARG HIREDIS_VERSION
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential curl ca-certificates libpcre2-dev zlib1g-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
# hiredis is linked statically so the runtime image needs no extra packages.
RUN curl -fsSL "https://github.com/redis/hiredis/archive/refs/tags/v${HIREDIS_VERSION}.tar.gz" | tar xz \
    && make -C "hiredis-${HIREDIS_VERSION}" CFLAGS="-fPIC -O2" USE_SSL=0 PREFIX=/build/hiredis install \
    && rm -f /build/hiredis/lib/*.so*
RUN curl -fsSL "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" | tar xz
COPY common /src/common
COPY nginx /src/nginx
RUN cd "nginx-${NGINX_VERSION}" \
    && ./configure --with-compat \
         --with-cc-opt="-I/build/hiredis/include" --with-ld-opt="-L/build/hiredis/lib" \
         --add-dynamic-module=/src/nginx \
    && make modules

COPY script/fetch-ranges /build/fetch-ranges
# Crawler IP ranges for the bot verifier, as of the image build; refresh them in production.
RUN /build/fetch-ranges /build/bot_ranges

FROM nginx:${NGINX_VERSION} AS nginx
ARG NGINX_VERSION
COPY --from=nginx-build /build/nginx-${NGINX_VERSION}/objs/ngx_http_repsheet_module.so /etc/nginx/modules/
COPY --from=nginx-build /build/bot_ranges /etc/nginx/bot_ranges
RUN sed -i '1i load_module modules/ngx_http_repsheet_module.so;' /etc/nginx/nginx.conf

# --------------------------------------------------------------------------
FROM rust:1-slim-trixie AS admin-build
WORKDIR /src
COPY common /src/common
COPY admin /src/admin
RUN cd admin && cargo build --release --locked

FROM debian:trixie-slim AS admin
COPY --from=admin-build /src/admin/target/release/repsheet-admin /usr/local/bin/repsheet-admin
USER nobody
EXPOSE 8090
# The container must listen on all interfaces; publish the port on the host's
# loopback only (see examples/docker-compose.yml). There is no login.
ENV REPSHEET_ADMIN_LISTEN=0.0.0.0:8090
ENTRYPOINT ["repsheet-admin"]

# --------------------------------------------------------------------------
# Passive detectors (detectors/passive): the log collector and analyzers.
FROM rust:1-slim-trixie AS passive-build
WORKDIR /src
COPY detectors/passive /src/passive
RUN cd passive && cargo build --release --locked

FROM debian:trixie-slim AS collector
COPY --from=passive-build /src/passive/target/release/repsheet-collector /usr/local/bin/repsheet-collector
# Reads nginx's access log; it needs read access to the file and nothing else.
USER nobody
ENV REPSHEET_COLLECTOR_METRICS=0.0.0.0:7402
ENTRYPOINT ["repsheet-collector"]

FROM debian:trixie-slim AS status-codes
COPY --from=passive-build /src/passive/target/release/repsheet-status-codes /usr/local/bin/repsheet-status-codes
USER nobody
EXPOSE 7400
ENV REPSHEET_STATUS_CODES_LISTEN=0.0.0.0:7400 \
    REPSHEET_STATUS_CODES_METRICS=0.0.0.0:7401
ENTRYPOINT ["repsheet-status-codes"]

FROM debian:trixie-slim AS bad-requests
COPY --from=passive-build /src/passive/target/release/repsheet-bad-requests /usr/local/bin/repsheet-bad-requests
USER nobody
EXPOSE 7403
ENV REPSHEET_BAD_REQUESTS_LISTEN=0.0.0.0:7403 \
    REPSHEET_BAD_REQUESTS_METRICS=0.0.0.0:7404
ENTRYPOINT ["repsheet-bad-requests"]

FROM debian:trixie-slim AS feeds
# Downloads feeds over HTTPS: needs the system's CA certificates.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=passive-build /src/passive/target/release/repsheet-feeds /usr/local/bin/repsheet-feeds
# The crawler ranges the bot verifier uses, as of the image build: no feed
# may block a search engine (REPSHEET_FEEDS_PROTECT).
COPY --from=nginx-build /build/bot_ranges /etc/repsheet/bot_ranges
USER nobody
ENV REPSHEET_FEEDS_METRICS=0.0.0.0:7405 \
    REPSHEET_FEEDS_PROTECT=/etc/repsheet/bot_ranges
ENTRYPOINT ["repsheet-feeds"]
