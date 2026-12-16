FROM node:24-bookworm-slim
WORKDIR /app
COPY --chown=node:node *.js package.json ./
COPY --chown=node:node public ./public
RUN mkdir /app/exports && chown node:node /app/exports
USER node
CMD ["node","demo.js"]

