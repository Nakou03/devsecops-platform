# Tableau de bord : build Vite, puis fichiers statiques servis par nginx non root.
FROM node:26.13.1-alpine3.24@sha256:6bd9ab43c0ec0190ca7b2d193906cb8b7edf6e7f4afa43ddeccd6452710bffb5 AS build
WORKDIR /app
COPY package.json package-lock.json .npmrc ./
# npm ci : installe exactement le lock (intégrité vérifiée), sans scripts d'installation.
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY index.html tsconfig.json vite.config.ts ./
COPY public public
COPY src src
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.31.7-alpine3.24@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e
# L'image nginx publiée retarde sur les correctifs Alpine : on les applique au build.
# La version de base reste épinglée ; le scan d'image vérifie le résultat à chaque build.
USER root
RUN apk upgrade --no-cache
COPY nginx/default.conf /etc/nginx/conf.d/default.conf
COPY nginx/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY --from=build /app/dist /usr/share/nginx/html
USER 101
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/ || exit 1
# Sans les scripts d'entrée de l'image (ils réécrivent la configuration) :
# compatible avec un système de fichiers en lecture seule.
ENTRYPOINT ["nginx", "-g", "daemon off;"]
