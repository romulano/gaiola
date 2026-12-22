# Gaiola — tudo roda em container; o host só precisa de Docker e make (PLANO.md, seção 12).
# Toda imagem de terceiros é fixada por tag@digest AQUI e precisa estar aprovada no
# auditoria/aprovadas.lock antes de rodar (seção 13). Trocar uma imagem = trocar a linha,
# `make auditar-imagens`, revisar o relatório e `make travar RELATORIO=...`.
# Em produção só rodam imagens construídas aqui (gaiola, gaiola-postgres, gaiola-ollama, sobre a
# gaiola-base gerada do deb.debian.org), auditadas com a regra de produção e travadas pelo ID
# no auditoria/proprias.lock (`make imagens`).

-include .env
export

IMG_COSIGN   := ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d
IMG_TRIVY    := aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
IMG_CLAMAV   := clamav/clamav:1.5.5-debian@sha256:cae7b04f62d66416f2355847b4b300df1d6c18244a15cc6ec1733665eafac9a4
IMG_GOLANG   := golang:1.27-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e
# Fonte do binário do Ollama (só arquivos copiados para a gaiola-ollama; nunca roda).
IMG_OLLAMA   := ollama/ollama:0.40.25@sha256:d77166071334b4e4f1047054cbf9492e444b2d34dcd4b4dea571ef3aeeed896d
IMAGENS_FONTE := $(IMG_OLLAMA)

# Imagens próprias. A base é Debian trixie minbase gerada pelo mmdebstrap a partir do
# deb.debian.org (assinaturas do apt conferidas), com trixie-security e trixie-updates.
IMG_BASE      := gaiola-base:trixie
BASE_DIAS     := 7
PROPRIAS      := gaiola-postgres:dev gaiola-ollama:dev gaiola:dev
LOCK_PROPRIAS := auditoria/proprias.lock

# Modelo de embedding: tag fixa e os dois digests conferidos no registro (seção 8).
MODELO           := bge-m3:567m
BGE_M3_MANIFESTO := sha256:7907646426070047a77226ac3e684fbbe8410524f7b4a74d02837e43f2146bab
BGE_M3_BLOB      := sha256:daec91ffb5dd0c27411bd71f29932917c49cf529a641d0168496c3a501e3062c

LOCK      := auditoria/aprovadas.lock
HOJE      := $(shell date +%F)
RELATORIO ?= $(lastword $(sort $(wildcard auditoria/imagens/*/) $(wildcard auditoria/modelo/*/)))
UG        := $(shell id -u):$(shell id -g)
CACHE_GO  := $(HOME)/.cache/gaiola-go
DADOS     := $(GAIOLA_DADOS_HOST)
SEG       := --cap-drop ALL --security-opt no-new-privileges
GO        := docker run --rm -u $(UG) $(SEG) -v $(CURDIR):/src -v $(CACHE_GO):/cache -w /src \
             -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod -e HOME=/tmp -e GOTOOLCHAIN=local
COMPOSE   := docker compose $(if $(shell docker info 2>/dev/null | grep -q 'Runtimes:.*nvidia' && echo s),-f compose.yaml -f compose.gpu.yaml,)

.PHONY: ajuda configurar auditar-imagens travar conferir-lock modelo auditar-modelo dependencias \
        formato vet teste teste-integracao verificar imagem imagens base conferir-proprias subir parar logs \
        diagnostico token conferir-modelo

ajuda:
	@echo "make configurar        cria .env e acesso.json a partir dos exemplos"
	@echo "make auditar-imagens   audita as imagens de terceiros (seção 13); não escreve o lock"
	@echo "make travar            grava no lock os vereditos aprovados (RELATORIO=<pasta>)"
	@echo "make modelo            baixa e audita o $(MODELO)"
	@echo "make verificar         formato + vet + testes + integração (sem GPU, Ollama ou modelo)"
	@echo "make imagens           gaiola-base (se velha) + gaiola-postgres, gaiola-ollama e gaiola, auditadas e travadas"
	@echo "make subir | parar | logs | diagnostico | token"

configurar:
	@test -f .env || { cp .env.exemplo .env; \
	  for v in GAIOLA_PG_SENHA GAIOLA_TOKEN_CANGACEIRO GAIOLA_TOKEN_BATEDOR GAIOLA_TOKEN_PAINEL GAIOLA_TOKEN_ADMIN; do \
	    sed -i "s|^$$v=.*|$$v=$$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')|" .env; done; \
	  echo ".env criado com tokens aleatórios — revise GAIOLA_DADOS_HOST"; }
	@test -f acesso.json || { cp acesso.exemplo.json acesso.json; echo "acesso.json criado"; }

# ---------- auditoria (seção 13) ----------

auditar-imagens:
	auditoria/auditar-imagens.sh auditoria/imagens/$(HOJE)

travar:
	@test -n "$(RELATORIO)" || { echo "nenhum relatório: rode make auditar-imagens"; exit 1; }
	@test -x auditoria/bin/auditor || { echo "auditor não compilado: rode make auditar-imagens"; exit 1; }
	docker run --rm --network none -u $(UG) $(SEG) --read-only -v $(CURDIR):/src -w /src $(IMG_GOLANG) \
	  /src/auditoria/bin/auditor travar --lock $(LOCK) $(RELATORIO)

# Shell puro, sem container: roda antes de qualquer imagem (inclusive o golang do auditor).
conferir-lock:
	@test -f $(LOCK) || { echo "sem $(LOCK): rode make auditar-imagens e make travar"; exit 1; }
	@refs="$(IMG_GOLANG) $(IMG_CLAMAV) $(IMAGENS_FONTE) $$(awk '/^FROM/ {print $$2}' Dockerfile imagens/*/Dockerfile 2>/dev/null)"; \
	 [ -f compose.yaml ] && refs="$$refs $$(GAIOLA_DADOS_HOST=/x GAIOLA_PG_SENHA=x docker compose -f compose.yaml -f compose.gpu.yaml config --images 2>/dev/null | grep -vE '^gaiola[-:]')"; \
	 erro=0; for r in $$refs; do \
	   case "$$r" in scratch|\$$*|gaiola:*|gaiola-*) continue;; esac; \
	   case "$$r" in *@sha256:*) ;; *) echo "imagem sem digest: $$r"; erro=1; continue;; esac; \
	   nome=$${r%%@*}; dig=$${r##*@}; \
	   awk -v n="$$nome" -v d="$$dig" '$$1=="imagem" { split($$2,a,"@"); if ((a[1]==n || "docker.io/library/" a[1]==n || "docker.io/" a[1]==n) && a[2]==d) ok=1 } END {exit !ok}' $(LOCK) \
	     || { echo "fora do lock: $$r"; erro=1; }; \
	 done; \
	 limite=$$(date -d '30 days ago' +%F); awk -v l="$$limite" '$$1!~/^#/ && $$(NF-1)<l {print "aviso: " $$2 " auditada há mais de 30 dias"}' $(LOCK); \
	 exit $$erro

modelo: conferir-lock
	@test -n "$(DADOS)" || { echo "defina GAIOLA_DADOS_HOST no .env (make configurar)"; exit 1; }
	@$(MAKE) --no-print-directory conferir-proprias PROPRIAS=gaiola-ollama:dev
	mkdir -p $(DADOS)/ollama
	docker rm -f gaiola-pull-modelo >/dev/null 2>&1 || true
	docker run -d --name gaiola-pull-modelo $(SEG) --read-only --tmpfs /tmp -u $(UG) \
	  -v $(DADOS)/ollama:/dados gaiola-ollama:dev >/dev/null
	docker exec gaiola-pull-modelo sh -c 'for i in $$(seq 30); do ollama list >/dev/null 2>&1 && break; sleep 1; done; ollama pull $(MODELO)'; \
	  s=$$?; docker rm -f gaiola-pull-modelo >/dev/null; exit $$s
	$(MAKE) auditar-modelo

auditar-modelo: conferir-lock
	@test -x auditoria/bin/auditor || { echo "auditor não compilado: rode make auditar-imagens"; exit 1; }
	mkdir -p auditoria/modelo/$(HOJE) auditoria/cache/clamav
	b=$(DADOS)/ollama/models/blobs/sha256-$(subst sha256:,,$(BGE_M3_BLOB)); test -f $$b || { echo "blob ausente: rode make modelo"; exit 1; }; \
	  docker run --rm --network none -u $(UG) $(SEG) -v $(CURDIR)/auditoria/cache/clamav:/var/lib/clamav:ro \
	    -v $$b:/scan/blob:ro --entrypoint clamscan $(IMG_CLAMAV) -i /scan/blob > auditoria/modelo/$(HOJE)/clamav.txt 2>&1; \
	  echo $$? > auditoria/modelo/$(HOJE)/clamav.codigo
	docker run --rm --network none -u $(UG) $(SEG) --read-only -v $(CURDIR):/src:ro \
	  -v $(CURDIR)/auditoria/modelo/$(HOJE):/saida -v $(DADOS)/ollama:/vol:ro -w /src $(IMG_GOLANG) \
	  /src/auditoria/bin/auditor modelo --saida /saida /vol $(MODELO) $(BGE_M3_MANIFESTO) $(BGE_M3_BLOB)
	@echo "revise auditoria/modelo/$(HOJE) e rode: make travar RELATORIO=auditoria/modelo/$(HOJE)"

conferir-modelo: conferir-lock
	@aprovado=$$(awk -v m="$(MODELO)" '$$1=="modelo" && $$2==m { for (i=3;i<=NF;i++) if ($$i ~ /^blob=/) print substr($$i,6) }' $(LOCK)); \
	 test -n "$$aprovado" || { echo "$(MODELO) fora do lock: rode make modelo e make travar"; exit 1; }; \
	 test "$$aprovado" = "$(BGE_M3_BLOB)" || { echo "blob do lock difere de BGE_M3_BLOB"; exit 1; }; \
	 b=$(DADOS)/ollama/models/blobs/sha256-$(subst sha256:,,$(BGE_M3_BLOB)); \
	 test -f $$b || { echo "modelo ausente no volume"; exit 2; }; \
	 atual=$$(docker run --rm --network none -u $(UG) $(SEG) --read-only -v $(CURDIR):/src:ro -v $$b:/blob:ro $(IMG_GOLANG) /src/auditoria/bin/auditor sha256 /blob); \
	 test "$$atual" = "$$aprovado" || { echo "blob no volume ($$atual) difere do lock ($$aprovado)"; exit 1; }; \
	 echo "modelo conferido: $$atual"

# ---------- desenvolvimento ----------

$(CACHE_GO):
	@mkdir -p $(CACHE_GO)

dependencias: conferir-lock $(CACHE_GO)
	$(GO) $(IMG_GOLANG) go mod download

formato: conferir-lock $(CACHE_GO)
	@out=$$($(GO) --network none $(IMG_GOLANG) gofmt -l cmd internal); if [ -n "$$out" ]; then echo "fora do gofmt:"; echo "$$out"; exit 1; fi

vet: conferir-lock $(CACHE_GO)
	$(GO) --network none -e GOFLAGS=-mod=readonly $(IMG_GOLANG) sh -c 'go vet ./... && \
	  fora=$$(go list -deps -f "{{if not .Standard}}{{.ImportPath}}{{end}}" ./cmd/auditor | grep -v "^gaiola/" || true); \
	  if [ -n "$$fora" ]; then echo "cmd/auditor importa fora da biblioteca padrão: $$fora"; exit 1; fi'

teste: conferir-lock $(CACHE_GO)
	$(GO) --network none -e GOFLAGS=-mod=readonly $(IMG_GOLANG) go test -race -count=1 ./...

teste-integracao: conferir-lock dependencias
	@$(MAKE) --no-print-directory conferir-proprias PROPRIAS=gaiola-postgres:dev
	docker compose -p gaiola-teste -f compose.teste.yaml up -d --wait
	$(GO) --network gaiola-teste_teste -e GOFLAGS=-mod=readonly -e GOPROXY=off \
	  -e GAIOLA_TESTE_PG=postgres://gaiola:teste-integracao-gaiola@postgres:5432/gaiola?sslmode=disable \
	  $(IMG_GOLANG) go test -count=1 -tags integracao ./...; \
	  s=$$?; docker compose -p gaiola-teste -f compose.teste.yaml down -v >/dev/null 2>&1; exit $$s

verificar: formato vet teste teste-integracao

# ---------- imagens próprias ----------

# Gera a gaiola-base do zero (deb.debian.org, sem Docker Hub) no container golang aprovado.
# O mmdebstrap confere as assinaturas do apt e limpa listas e cache do apt no fim; sem /dev
# no tar (o Docker cria o /dev ao rodar; device node em imagem reprova na heurística extracao).
base: conferir-lock
	mkdir -p auditoria/cache/base
	docker run --rm --security-opt no-new-privileges -v $(CURDIR)/auditoria/cache/base:/out $(IMG_GOLANG) sh -c '\
	  set -e; apt-get update -qq; apt-get install -y -qq --no-install-recommends mmdebstrap debian-archive-keyring >/dev/null; \
	  mmdebstrap --mode=root --variant=minbase --skip=chroot/mount --skip=output/dev --format=tar \
	    --keyring=/usr/share/keyrings/debian-archive-keyring.gpg \
	    --customize-hook="chroot \"\$$1\" apt-get -y upgrade" \
	    trixie /out/base.tar \
	    "deb http://deb.debian.org/debian trixie main" \
	    "deb http://deb.debian.org/debian trixie-updates main" \
	    "deb http://deb.debian.org/debian-security trixie-security main"; \
	  chown $(UG) /out/base.tar'
	docker import -c 'CMD ["/bin/false"]' -c 'LABEL gaiola.base.criada=$(HOJE)' auditoria/cache/base/base.tar $(IMG_BASE) >/dev/null
	auditoria/auditar-proprias.sh auditoria/proprias/$(HOJE) $(IMG_BASE)

# Reconstrói a base se faltar ou tiver mais de BASE_DIAS (atualizações de segurança do Debian),
# depois constrói e audita as três imagens de produção. Reprovada não entra no lock e não sobe.
imagens: conferir-lock
	@criada=$$(docker image inspect -f '{{index .Config.Labels "gaiola.base.criada"}}' $(IMG_BASE) 2>/dev/null || true); \
	 if [ -z "$$criada" ] || [ "$$criada" \< "$$(date -d '$(BASE_DIAS) days ago' +%F)" ]; then $(MAKE) --no-print-directory base || exit 1; fi
	@$(MAKE) --no-print-directory conferir-proprias PROPRIAS=$(IMG_BASE)
	docker build --build-arg IMG_GOLANG=$(IMG_GOLANG) --build-arg IMG_BASE=$(IMG_BASE) -f imagens/postgres/Dockerfile -t gaiola-postgres:dev .
	docker build --build-arg IMG_OLLAMA=$(IMG_OLLAMA) --build-arg IMG_BASE=$(IMG_BASE) -f imagens/ollama/Dockerfile -t gaiola-ollama:dev .
	docker build --build-arg IMG_GOLANG=$(IMG_GOLANG) -t gaiola:dev .
	auditoria/auditar-proprias.sh auditoria/proprias/$(HOJE) $(PROPRIAS)

imagem: imagens

# O ID local de cada imagem própria tem de ser o travado (aprovado com a regra de produção).
conferir-proprias:
	@test -f $(LOCK_PROPRIAS) || { echo "sem $(LOCK_PROPRIAS): rode make imagens"; exit 1; }
	@erro=0; for i in $(PROPRIAS); do \
	   atual=$$(docker image inspect -f '{{.Id}}' $$i 2>/dev/null) || { echo "imagem ausente: $$i (rode make imagens)"; erro=1; continue; }; \
	   awk -v n="$$i" -v d="$$atual" '$$1=="propria" && $$2==n && $$3==d {ok=1} END {exit !ok}' $(LOCK_PROPRIAS) \
	     || { echo "$$i ($$atual) não é a imagem aprovada: rode make imagens"; erro=1; }; \
	 done; exit $$erro

subir: conferir-lock
	@$(MAKE) --no-print-directory conferir-modelo; s=$$?; \
	  if [ $$s = 2 ]; then $(MAKE) modelo && echo "modelo baixado: revise e rode make travar RELATORIO=auditoria/modelo/$(HOJE), depois make subir"; exit 1; fi; \
	  test $$s = 0
	@$(MAKE) --no-print-directory conferir-proprias
	mkdir -p $(DADOS)/postgres $(DADOS)/ollama
	$(COMPOSE) up -d --wait || { $(COMPOSE) logs --tail=20 gaiola; exit 1; }
	@echo "gaiola no ar em http://127.0.0.1:$(GAIOLA_PORTA)"

parar:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs -f --tail=100

diagnostico: conferir-lock
	docker compose exec gaiola gaiola diagnostico

token:
	@grep -E '^GAIOLA_TOKEN_' .env
