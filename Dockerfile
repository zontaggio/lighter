FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG BUILD=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X github.com/zontaggio/lighter/internal/app.Build=$BUILD" -o /lighter .

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /lighter /lighter
VOLUME /data/lighter
EXPOSE 8080
HEALTHCHECK --interval=30s --start-period=5s --start-interval=1s CMD ["/lighter", "health"]
ENTRYPOINT ["/lighter"]
