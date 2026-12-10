FROM node:22-bookworm-slim
WORKDIR /app
COPY package.json setup.mjs server.mjs test.mjs ./
COPY public ./public
ENV HOST=0.0.0.0
EXPOSE 3000
CMD ["npm","start"]
