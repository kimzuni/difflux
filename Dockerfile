FROM oven/bun:1-alpine AS builder

WORKDIR /app

COPY package.json bun.lock ./
RUN bun install --frozen-lockfile

COPY tsconfig.json ./
COPY src ./src
RUN bun run build



FROM oven/bun:1-alpine AS runtime

RUN apk add --no-cache nmap ca-certificates

COPY --from=projectdiscovery/katana:latest /usr/local/bin/katana /usr/local/bin/katana
COPY --from=projectdiscovery/nuclei:latest /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=builder /app/dist/index.js /app/dist/index.js

RUN mkdir -p /output /home/bun/.config/nuclei /home/bun/nuclei-templates \
	&& chown -R bun:bun /app /output /home/bun

ENV HOME=/home/bun
ENV XDG_CONFIG_HOME=/home/bun/.config

USER bun
WORKDIR /output

ENTRYPOINT ["bun", "/app/dist/index.js"]
CMD ["--help"]
