FROM node:22-slim AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:22-slim
WORKDIR /app
ENV NODE_ENV=production
COPY package*.json ./
RUN npm ci --omit=dev
COPY --from=build /app/dist ./dist
COPY drizzle ./drizzle
COPY public ./public
COPY compat ./compat
EXPOSE 8080
CMD ["sh", "-c", "node dist/scripts/migrate.js && node dist/src/index.js"]
