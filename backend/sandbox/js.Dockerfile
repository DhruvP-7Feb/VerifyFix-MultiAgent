# VerifyFix JavaScript / Node.js Sandbox Image (Phase D — Split Runtime)
FROM node:20-slim

ENV NODE_ENV=test
ENV NODE_PATH=/app:/usr/local/lib/node_modules

RUN npm install -g --omit=dev \
    express \
    supertest \
    axios \
    jsonwebtoken \
    lodash \
    cors \
    dotenv

RUN useradd --create-home --shell /bin/sh sandbox
USER sandbox
WORKDIR /app

CMD ["node"]
