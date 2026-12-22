#!/usr/bin/env bash
# Auditoria das imagens construídas aqui (gaiola-base, gaiola-postgres, gaiola-ollama, gaiola).
# Mesmas checagens das imagens de terceiros (comum.sh), sempre com a REGRA DE PRODUÇÃO:
# CVE CRITICAL/HIGH com correção, segredo, ClamAV ≠ 0 ou heurística grave reprova. Aprovada,
# a imagem entra no auditoria/proprias.lock pelo ID; o make confere o ID antes de rodá-la.
#
# Variáveis (o Makefile exporta): IMG_TRIVY IMG_CLAMAV IMG_GOLANG, todas aprovadas no lock.
# Uso: auditoria/auditar-proprias.sh <pasta-de-saida> <imagem:tag>...
set -euo pipefail

: "${IMG_TRIVY:?}" "${IMG_CLAMAV:?}" "${IMG_GOLANG:?}"
[[ $# -ge 2 ]] || { echo "uso: $0 <pasta-de-saida> <imagem:tag>..." >&2; exit 2; }
RAIZ=$(realpath "$(dirname "$0")/..")
SAIDA=$(realpath -m "$1"); shift
# no lock, a pasta do relatório vai relativa ao projeto (sem caminho da máquina) quando está dentro dele
if [[ $SAIDA == "$RAIZ"/* ]]; then PASTA_LOCK=${SAIDA#"$RAIZ"/}; else PASTA_LOCK=$SAIDA; fi
CACHE="$RAIZ/auditoria/cache"
UG="$(id -u):$(id -g)"
[[ -x "$RAIZ/auditoria/bin/auditor" ]] || { echo "auditor não compilado: rode make auditar-imagens" >&2; exit 1; }
[[ -f "$CACHE/trivy/db/trivy.db" ]] || { echo "base do Trivy ausente: rode make auditar-imagens" >&2; exit 1; }
compgen -G "$CACHE/clamav/main.c[vl]d" >/dev/null || { echo "base do ClamAV ausente: rode make auditar-imagens" >&2; exit 1; }
mkdir -p "$SAIDA"
TRAB=$(mktemp -d "$RAIZ/auditoria/trab-XXXXXX")
trap 'chmod -R u+rwX "$TRAB" 2>/dev/null; rm -rf "$TRAB"' EXIT

source "$RAIZ/auditoria/comum.sh"
LOCAL=1

reprovou=0
for img in "$@"; do
  [[ $img == gaiola:* || $img == gaiola-* ]] || { echo "não é imagem própria: $img" >&2; exit 2; }
  coletar "$img"
  if veredito "$img" sim; then
    docker run --rm --network none -u "$UG" --read-only --cap-drop ALL --security-opt no-new-privileges \
      -v "$RAIZ":/src -v "$SAIDA":"$SAIDA" -w /src "$IMG_GOLANG" \
      /src/auditoria/bin/auditor travar-propria --lock auditoria/proprias.lock "$PASTA_LOCK/$(nome_pasta "$img")"
  else
    reprovou=1
  fi
done
[[ $reprovou == 0 ]] || { echo "há imagens próprias REPROVADAS: não sobem" >&2; exit 1; }
