FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG BUILD=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X github.com/zontaggio/jangada/internal/app.Build=$BUILD" -o /jangada .

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /jangada /jangada
VOLUME /data/jangada
EXPOSE 8080
HEALTHCHECK --interval=30s --start-period=5s --start-interval=1s CMD ["/jangada", "health"]
ENTRYPOINT ["/jangada"]
