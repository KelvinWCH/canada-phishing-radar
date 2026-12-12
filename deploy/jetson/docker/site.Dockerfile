# syntax=docker/dockerfile:1

FROM node:24-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f AS build
ENV CI=1 \
    NG_CLI_ANALYTICS=false \
    NODE_OPTIONS=--max-old-space-size=1536 \
    npm_config_update_notifier=false \
    npm_config_fund=false \
    npm_config_audit=false
WORKDIR /repo/web
COPY web/package.json web/package-lock.json web/.npmrc ./
RUN npm ci
COPY web/angular.json web/tsconfig.json web/tsconfig.app.json web/tsconfig.spec.json web/tsconfig.e2e.json ./
COPY web/scripts/ ./scripts/
COPY web/public/ ./public/
COPY web/src/ ./src/
RUN node scripts/check-licenses.mjs && npx ng build --configuration production
LABEL io.phishing-radar.image="site-build"

FROM nginxinc/nginx-unprivileged:1.30-alpine@sha256:f5116ed4606f3eb015dd4a8e28cb9b351476dc0ad4bc6e9f93b19cec130cdf03
USER root
RUN rm -f /etc/nginx/conf.d/default.conf \
    && rm -rf /usr/share/nginx/html/* \
    && mkdir -p /usr/share/nginx/html/site-data
COPY deploy/jetson/docker/site-nginx.conf /etc/nginx/nginx.conf
COPY --from=build /repo/web/dist/web/browser/ /usr/share/nginx/html/
USER 101
EXPOSE 8088
STOPSIGNAL SIGQUIT
CMD ["nginx", "-g", "daemon off;"]
LABEL io.phishing-radar.image="site"
