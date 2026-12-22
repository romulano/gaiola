#!/usr/bin/env bash
# Auditoria das imagens de terceiros (PLANO.md, seção 13). Só orquestra comandos docker e lê
# códigos de saída; quem decide é o `auditor` em Go. Nunca escreve o lock (isso é `make travar`).
#
# Variáveis obrigatórias (o Makefile exporta, todas em nome:tag@sha256:<digest>):
#   IMG_COSIGN IMG_TRIVY IMG_CLAMAV IMG_GOLANG   ferramentas e build (arranque)
#   IMAGENS_FONTE                                imagens usadas só como fonte de arquivos das
#                                                imagens próprias (hoje: ollama). A regra de produção
#                                                (CVE com correção bloqueia) vale na imagem final,
#                                                em auditar-proprias.sh (decisão do dono, 2026-12-22)
# Uso: auditoria/auditar-imagens.sh <pasta-de-saida>
set -euo pipefail

: "${IMG_COSIGN:?}" "${IMG_TRIVY:?}" "${IMG_CLAMAV:?}" "${IMG_GOLANG:?}" "${IMAGENS_FONTE:?}"
RAIZ=$(realpath "$(dirname "$0")/..")
SAIDA=$(realpath -m "$1")
CACHE="$RAIZ/auditoria/cache"
BIN="$RAIZ/auditoria/bin"
UG="$(id -u):$(id -g)"
mkdir -p "$SAIDA" "$CACHE/trivy" "$CACHE/clamav" "$BIN"
TRAB=$(mktemp -d "$RAIZ/auditoria/trab-XXXXXX")
trap 'chmod -R u+rwX "$TRAB" 2>/dev/null; rm -rf "$TRAB"' EXIT

source "$RAIZ/auditoria/comum.sh"

for i in "$IMG_COSIGN" "$IMG_TRIVY" "$IMG_CLAMAV" "$IMG_GOLANG" $IMAGENS_FONTE; do exige_digest "$i"; done

# Aviso de reauditoria: entradas do lock com relatório de mais de 30 dias.
if [[ -f "$RAIZ/auditoria/aprovadas.lock" ]]; then
  limite=$(date -d '30 days ago' +%F)
  awk -v l="$limite" '$1=="imagem" && $3<l {print "aviso: " $2 " auditada em " $3 " (mais de 30 dias)"}' "$RAIZ/auditoria/aprovadas.lock" >&2 || true
fi

log "0. cosign: a própria imagem, assinada pela conta do projeto sigstore"
docker pull -q "$IMG_COSIGN" >/dev/null
COSIGN_RUN=(docker run --rm --read-only --tmpfs /tmp -e HOME=/tmp --cap-drop ALL --security-opt no-new-privileges -u "$UG")
"${COSIGN_RUN[@]}" "$IMG_COSIGN" verify "$IMG_COSIGN" \
  --certificate-identity keyless@projectsigstore.iam.gserviceaccount.com \
  --certificate-oidc-issuer https://accounts.google.com >/dev/null 2>"$TRAB/cosign.err" \
  || { cat "$TRAB/cosign.err" >&2; falha "assinatura da imagem do cosign inválida"; }

log "1. cosign: assinatura do Trivy"
"${COSIGN_RUN[@]}" "$IMG_COSIGN" verify "$IMG_TRIVY" \
  --certificate-identity-regexp '^https://github.com/aquasecurity/trivy/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null 2>"$TRAB/cosign.err" \
  || { cat "$TRAB/cosign.err" >&2; falha "assinatura do Trivy inválida"; }
echo "Trivy assinado por github.com/aquasecurity/trivy"

log "2. Trivy: base de CVEs (única etapa com rede) e o ClamAV antes do primeiro uso"
docker pull -q "$IMG_TRIVY" >/dev/null
"${TRIVY_RUN[@]}" "$IMG_TRIVY" image --cache-dir /cache --download-db-only --quiet
docker pull -q "$IMG_CLAMAV" >/dev/null
mkdir -p "$TRAB/pre"
docker save "$(por_digest "$IMG_CLAMAV")" -o "$TRAB/img.tar"
"${TRIVY_RUN[@]}" --network none -v "$TRAB/pre":/out "$IMG_TRIVY" image --cache-dir /cache \
  --input /trab/img.tar --skip-db-update --offline-scan --scanners vuln,secret --format json --output /out/clamav.json --quiet
rm -f "$TRAB/img.tar"

log "3. ClamAV: base (com rede)"
docker run --rm -u "$UG" --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp \
  -v "$CACHE/clamav":/var/lib/clamav --entrypoint freshclam "$IMG_CLAMAV" \
  --stdout --log=/tmp/freshclam.log --datadir=/var/lib/clamav

ARRANQUE=("$IMG_COSIGN" "$IMG_TRIVY" "$IMG_CLAMAV" "$IMG_GOLANG")
for img in "${ARRANQUE[@]}"; do coletar "$img"; done

log "4. barreira: ClamAV das imagens do arranque"
for img in "${ARRANQUE[@]}"; do
  c=$(cat "$SAIDA/$(nome_pasta "$img")/clamav.codigo")
  [[ "$c" == 0 ]] || falha "clamscan código $c em $img"
done

log "5. compila o auditor (golang sem rede, só biblioteca padrão)"
docker run --rm --network none -u "$UG" --read-only --tmpfs /tmp -e HOME=/tmp -e GOCACHE=/tmp/go-build \
  -e GOFLAGS=-mod=readonly -e GOTOOLCHAIN=local -e CGO_ENABLED=0 --cap-drop ALL --security-opt no-new-privileges \
  -v "$RAIZ":/src -w /src "$IMG_GOLANG" go build -trimpath -o auditoria/bin/auditor ./cmd/auditor

log "6. veredito do arranque"
reprovou=0
for img in "${ARRANQUE[@]}"; do veredito "$img" nao || reprovou=1; done
[[ $reprovou == 0 ]] || falha "ferramenta de auditoria ou golang reprovado"

log "7. imagens-fonte (malware, segredos, heurísticas; a regra de produção vale na imagem própria)"
for img in $IMAGENS_FONTE; do
  coletar "$img"
  veredito "$img" nao || reprovou=1
done

log "fim: $SAIDA"
[[ $reprovou == 0 ]] || { echo "há imagens REPROVADAS; o lock não deve recebê-las" >&2; exit 1; }
echo "tudo aprovado; revise o relatório e rode: make travar RELATORIO=$SAIDA"
