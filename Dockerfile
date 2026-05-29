# ── Stage 1: Build ───────────────────────────────────────────────
FROM golang:1.25-alpine AS builder

RUN apk add --no-cache gcc musl-dev

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -ldflags="-s -w" -trimpath -o /llamaq ./cmd/llamaq/

# ── Stage 2: Runtime ─────────────────────────────────────────────
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /llamaq /llamaq

# LlamaQ listens on 11434 by default
EXPOSE 11434

USER nonroot:nonroot

ENTRYPOINT ["/llamaq"]
CMD ["serve"]
