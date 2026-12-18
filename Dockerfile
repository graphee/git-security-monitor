FROM aquasec/trivy:0.77.0 AS trivy
FROM oven/bun:1.4.4-slim
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
WORKDIR /app
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production --ignore-scripts && mkdir /data && chown bun:bun /data
COPY src ./src
ENV GSM_HOME=/data
USER bun
ENTRYPOINT ["bun","src/cli.ts"]
CMD ["--help"]
