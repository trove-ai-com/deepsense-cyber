FROM node:20-alpine AS build

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY . .
RUN npm run build

FROM nginx:1.27-alpine

COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx/default.conf.template /etc/nginx/templates/default.conf.template

# Overridden in-cluster by Helm; default supports local `docker run --network host`.
ENV REASONING_URL=http://127.0.0.1:8090
ENV REASONING_NETWORK_URL=http://127.0.0.1:8091
ENV MONITORING_URL=http://127.0.0.1:8081

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]