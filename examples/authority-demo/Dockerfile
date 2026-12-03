FROM golang:1.25-bookworm AS transport
WORKDIR /src
COPY w1-header-pilot/transport/ ./
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -o /http6-transport .

FROM python:3.13-slim-bookworm
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libsodium23 openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --no-create-home --user-group --uid 10001 http6
RUN pip install --no-cache-dir gunicorn==27.0.1 jsonschema==4.26.0

WORKDIR /demo
COPY --from=transport /http6-transport /usr/local/bin/http6-transport
COPY w1-header-pilot/ ./w1-header-pilot/
COPY http6-clean-website/ ./http6-clean-website/

ENV HTTP6_DEMO_TRANSPORT=/usr/local/bin/http6-transport \
    PORT=8080 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 10001:10001
WORKDIR /demo/w1-header-pilot/authority_demo
EXPOSE 8080
CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:$PORT --workers 1 --threads 8 --timeout 45 --graceful-timeout 35 --no-control-socket 'hosted:create_app()'"]
