FROM oven/bun:1-alpine AS builder

WORKDIR /app

COPY package.json bun.lock ./
RUN bun install --frozen-lockfile

COPY tsconfig.json ./
COPY src ./src
RUN bun run build


FROM alpine:3.21 AS ffuf-builder

ARG TARGETARCH

# latest pin (2026-12-11)
ARG FFUF_VERSION=2.3.0
ARG SECLISTS_REF=0d0d3f348bf35f373f50c033c05b1ef18c92e4c3

RUN apk add --no-cache curl tar \
	&& mkdir -p /tmp/ffuf \
	&& curl -fsSL \
		"https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_${TARGETARCH}.tar.gz" \
		-o /tmp/ffuf/ffuf.tar.gz \
	&& tar -xzf /tmp/ffuf/ffuf.tar.gz -C /tmp/ffuf ffuf \
	&& install -m 0755 /tmp/ffuf/ffuf /usr/local/bin/ffuf \
	&& rm -rf /tmp/ffuf

RUN mkdir -p /wordlists \
	&& curl -fsSL \
		"https://raw.githubusercontent.com/danielmiessler/SecLists/${SECLISTS_REF}/Discovery/Web-Content/common.txt" \
		-o /wordlists/common.txt


FROM oven/bun:1-alpine AS runtime

RUN apk add --no-cache nmap nmap-scripts ca-certificates

COPY --from=projectdiscovery/katana:v1.9.0 /usr/local/bin/katana /usr/local/bin/katana
COPY --from=projectdiscovery/httpx:v1.13.1 /usr/local/bin/httpx /usr/local/bin/httpx
COPY --from=projectdiscovery/nuclei:v3.11.1 /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=ffuf-builder /usr/local/bin/ffuf /usr/local/bin/ffuf
COPY --from=ffuf-builder /wordlists/common.txt /usr/local/share/difflux/wordlists/common.txt
COPY --from=builder /app/dist/index.js /app/dist/index.js

RUN mkdir -p /app/difflux-output /app/wordlists /output /home/bun/.config/nuclei /home/bun/nuclei-templates \
	&& chown -R bun:bun /app /output /home/bun

ENV HOME=/home/bun
ENV XDG_CONFIG_HOME=/home/bun/.config
ENV DIFFLUX_BUNDLED_WORDLIST=/usr/local/share/difflux/wordlists/common.txt

USER bun
WORKDIR /app

ARG PRELOAD_NUCLEI_TEMPLATES=false
RUN if [ "$PRELOAD_NUCLEI_TEMPLATES" = "true" ]; then nuclei -ut -silent; fi

ENTRYPOINT ["bun", "/app/dist/index.js"]
CMD ["--help"]
