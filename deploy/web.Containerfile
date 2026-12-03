FROM docker.io/library/node:22-slim AS build
WORKDIR /w
COPY package*.json ./
RUN npm ci
COPY . .
ARG VITE_SERVER_URL
ENV VITE_SERVER_URL=$VITE_SERVER_URL
RUN npm run build

FROM docker.io/library/caddy:2-alpine
COPY --from=build /w/dist /srv
COPY Caddyfile.container /etc/caddy/Caddyfile
