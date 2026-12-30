# To look at the network from inside a container called web:
#
#   docker build -t isitdns .
#   docker run --rm --network container:web isitdns db:5432
FROM golang:1-alpine AS build
WORKDIR /src
COPY . .
ARG VERSION=docker
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /isitdns .

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /isitdns /isitdns
USER 65534
ENTRYPOINT ["/isitdns"]
