FROM golang:1.23-alpine AS builder
WORKDIR /app
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN go build -o /app/logicbox-web ./cmd/web

FROM alpine:3.20
WORKDIR /app
RUN apk add --no-cache ca-certificates tzdata
COPY --from=builder /app/logicbox-web /app/logicbox-web
COPY web /app/web
COPY migrations /app/migrations
RUN mkdir -p /app/uploads
ENV APP_ENV=production
ENV APP_PORT=8080
ENV UPLOAD_DIR=/app/uploads
EXPOSE 8080
CMD ["/app/logicbox-web"]
