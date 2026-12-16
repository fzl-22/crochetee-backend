# syntax=docker/dockerfile:1

# ---- Build stage ----
FROM golang:1.27-alpine AS builder

ARG GIT_SHA=unknown
ARG BUILD_TIME=

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN BUILD_TIME_VAL="${BUILD_TIME:-$(date -u '+%Y-%m-%dT%H:%M:%SZ')}" && \
    CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags "-X crochetee/backend/internal/build.GitSHA=${GIT_SHA} -X crochetee/backend/internal/build.BuildTime=${BUILD_TIME_VAL}" \
    -o /out/crochetee ./cmd/crochetee

# ---- Runtime stage ----
FROM alpine:3.24

RUN apk add --no-cache ca-certificates tzdata
RUN addgroup -S crochetee && adduser -S -G crochetee crochetee

COPY --from=builder /out/crochetee /usr/local/bin/crochetee

USER crochetee

EXPOSE 8899

ENTRYPOINT ["/usr/local/bin/crochetee"]
