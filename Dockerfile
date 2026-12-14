FROM golang:1.27-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/proxy-server .

FROM alpine:3.22

RUN apk --no-cache add ca-certificates \
    && addgroup -S proxy \
    && adduser -S -G proxy proxy
COPY --from=build /out/proxy-server /usr/local/bin/proxy-server

USER proxy
EXPOSE 1080 8443
ENTRYPOINT ["/usr/local/bin/proxy-server"]
