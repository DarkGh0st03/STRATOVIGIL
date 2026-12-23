# SPDX-License-Identifier: AGPL-3.0-or-later
# Image of the confined profile. Built only by build-image.mjs: the build
# context is a directory that script fills with the compiled product, its
# production packages and its licence files. The build uses no network.
FROM node:26.14.0-trixie-slim@sha256:0266f6c9d930c7e62881a56f737231ea23fc02b0e96703da0784a09032f71389
COPY --chown=0:0 . /app/
WORKDIR /app
USER 10001:10001
ENTRYPOINT ["node"]
CMD ["/app/dist/application/main.js", "--help"]
