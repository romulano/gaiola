# Imagem da Gaiola (PLANO.md, seções 12 e 13). A imagem de build vem fixada por digest do
# Makefile (IMG_GOLANG, conferida no aprovadas.lock); a final é scratch: só o binário estático,
# sem shell, sem pacotes do sistema, sem CVE de distribuição.
ARG IMG_GOLANG
FROM ${IMG_GOLANG} AS construcao
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
RUN go build -trimpath -ldflags="-s -w -buildid=" -o /out/gaiola ./cmd/gaiola

FROM scratch
COPY --from=construcao /out/gaiola /usr/local/bin/gaiola
USER 1000:1000
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/gaiola"]
CMD ["servir"]
