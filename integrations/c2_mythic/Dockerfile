# Mythic-MCP: the MCP server that fronts a Mythic C2 for the RedAmon agent.
# Built from nbaertsch/Mythic-MCP, pinned by commit. The agent dials this over
# Streamable HTTP at :3333/mcp; this container in turn talks to Mythic's Hasura
# GraphQL + REST using MYTHIC_URL / MYTHIC_API_TOKEN (set in the stack .env).
#
# Build needs the Go module proxy + github.com (both on the default allowlist):
#   docker compose -f docker-compose.yml -f docker-compose.c2.yml build mythic-mcp

FROM golang:1.23-alpine AS build
# Pin: nbaertsch/Mythic-MCP @ 77730e6 (no upstream tags yet). Override with
# --build-arg MYTHIC_MCP_REF=<ref> to track a newer revision.
ARG MYTHIC_MCP_REF=77730e65191039699c1580e5a8174baf28260776
RUN apk add --no-cache git
WORKDIR /src
RUN git clone https://github.com/nbaertsch/Mythic-MCP.git . \
 && git checkout "${MYTHIC_MCP_REF}"
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mythic-mcp ./cmd/mythic-mcp

FROM alpine:3.20
RUN apk add --no-cache ca-certificates \
 && adduser -D -u 10001 mcp
COPY --from=build /out/mythic-mcp /usr/local/bin/mythic-mcp
USER mcp
# HTTP transport is the binary's default; stated here so it is explicit.
ENV MCP_TRANSPORT=http \
    MCP_HTTP_PORT=3333
EXPOSE 3333
ENTRYPOINT ["/usr/local/bin/mythic-mcp"]
