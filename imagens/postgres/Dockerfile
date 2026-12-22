# gaiola-postgres: PostgreSQL 17 + pgvector 0.8.7 do repositório oficial do PostgreSQL (PGDG),
# sobre a base Debian construída aqui (gaiola-base). Sem imagem do Docker Hub em produção, sem
# gosu e sem docker-entrypoint.sh: o entrypoint é o pgentrada (Go, só biblioteca padrão).
ARG IMG_GOLANG
ARG IMG_BASE
FROM ${IMG_GOLANG} AS construcao
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
COPY go.mod go.sum ./
COPY cmd/pgentrada ./cmd/pgentrada
RUN go build -trimpath -ldflags="-s -w -buildid=" -o /out/pgentrada ./cmd/pgentrada

FROM ${IMG_BASE}
ARG PGVECTOR_VERSAO=0.8.7-2.pgdg13+1
# Chave do PGDG versionada no repositório; a impressão digital oficial é
# B97B 0AFC AA1A 47F0 44F2 44A0 7FCC 7D46 ACCC 4CF8 e o sha256 do arquivo é conferido aqui.
COPY imagens/postgres/pgdg.asc /usr/share/keyrings/pgdg.asc
RUN set -eu; \
    echo "0144068502a1eddd2a0280ede10ef607d1ec592ce819940991203941564e8e76  /usr/share/keyrings/pgdg.asc" | sha256sum -c -; \
    echo "deb [signed-by=/usr/share/keyrings/pgdg.asc] http://apt.postgresql.org/pub/repos/apt trixie-pgdg main" > /etc/apt/sources.list.d/pgdg.list; \
    mkdir -p /etc/postgresql-common; echo "create_main_cluster = false" > /etc/postgresql-common/createcluster.conf; \
    apt-get update; \
    apt-get -y upgrade; \
    apt-get install -y --no-install-recommends postgresql-17 "postgresql-17-pgvector=${PGVECTOR_VERSAO}"; \
    apt-get clean; rm -rf /var/lib/apt/lists/* /var/cache/apt/* /var/log/apt /var/log/dpkg.log; \
    # O ssl-cert gera um par "snakeoil" no build: a mesma chave privada em todo container. A
    # Gaiola não usa TLS no Postgres (rede interna, ssl=off do initdb): o par sai da imagem.
    rm -f /etc/ssl/private/ssl-cert-snakeoil.key /etc/ssl/certs/ssl-cert-snakeoil.pem; \
    # Roda como 1000 com no-new-privileges: setuid/setgid não têm uso, só superfície.
    find / -xdev -type f -perm /6000 -exec chmod ug-s {} +; \
    echo "gaiola:x:1000:1000:gaiola:/var/lib/postgresql:/usr/sbin/nologin" >> /etc/passwd; \
    echo "gaiola:x:1000:" >> /etc/group; \
    mkdir -p /var/lib/postgresql/data; chown -R 1000:1000 /var/lib/postgresql
COPY --from=construcao /out/pgentrada /usr/local/bin/pgentrada
ENV PGDATA=/var/lib/postgresql/data
USER 1000:1000
EXPOSE 5432
STOPSIGNAL SIGINT
ENTRYPOINT ["/usr/local/bin/pgentrada"]
