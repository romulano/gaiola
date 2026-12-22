# Funções comuns da auditoria (PLANO.md, seção 13), usadas por auditar-imagens.sh (terceiros) e
# auditar-proprias.sh (imagens construídas aqui). As MESMAS checagens valem para as duas:
# Trivy sem rede, ClamAV sem rede, heurísticas sobre o sistema de arquivos exportado (a imagem
# nunca é executada) e veredito do auditor em Go. Espera RAIZ, SAIDA, CACHE, TRAB, UG,
# IMG_TRIVY, IMG_CLAMAV e IMG_GOLANG definidos.

log() { printf '\n[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
falha() { echo "ABORTADO: $*" >&2; exit 1; }
exige_digest() { [[ "$1" == *@sha256:* ]] || falha "imagem sem digest: $1"; }
# repo@sha256:..., a forma que o docker aceita em inspect/save/create
por_digest() { local nome=${1%%@*} dig=${1##*@}; local barra=${nome%/*}; local ultimo=${nome##*/}
  [[ "$nome" == */* ]] || barra=""; echo "${barra:+$barra/}${ultimo%%:*}@$dig"; }
nome_pasta() { echo "${1%%@*}" | tr '/:' '__'; }

TRIVY_RUN=(docker run --rm -u "$UG" --cap-drop ALL --security-opt no-new-privileges
  -e HOME=/tmp -e TMPDIR=/trab -v "$CACHE/trivy":/cache -v "$TRAB":/trab)

coletar() { # <imagem nome:tag@sha256> → relatório em $SAIDA/<pasta>
  local img=$1 ref
  if [[ ${LOCAL:-0} == 1 ]]; then ref=$img; else ref=$(por_digest "$1"); fi
  local d="$SAIDA/$(nome_pasta "$img")"; mkdir -p "$d"
  log "=== $img"
  [[ ${LOCAL:-0} == 1 ]] || docker pull -q "$img" >/dev/null
  docker inspect "$ref" > "$d/inspect.json"
  docker history --no-trunc --format '{{.CreatedBy}}' "$ref" > "$d/historico.txt"
  if [[ ${LOCAL:-0} == 1 ]]; then echo '{"local": true}' > "$d/proveniencia.json"
  else docker buildx imagetools inspect "$img" --format '{{json .Provenance}}' > "$d/proveniencia.json" 2>/dev/null || echo '{}' > "$d/proveniencia.json"; fi

  log "trivy, sem rede"
  docker save "$ref" -o "$TRAB/img.tar"
  "${TRIVY_RUN[@]}" --network none -v "$d":/out "$IMG_TRIVY" image --cache-dir /cache \
    --input /trab/img.tar --skip-db-update --offline-scan --scanners vuln,secret \
    --format json --output /out/trivy.json --quiet
  rm -f "$TRAB/img.tar"

  log "sistema de arquivos (a imagem não é executada)"
  local cid; cid=$(docker create "$ref" true)
  docker export "$cid" -o "$TRAB/fs.tar"; docker rm "$cid" >/dev/null
  mkdir -p "$TRAB/fs"
  local erros_tar; erros_tar=$(tar -xf "$TRAB/fs.tar" -C "$TRAB/fs" --no-same-owner --no-same-permissions 2>&1 >/dev/null || true)
  chmod -R u+rwX "$TRAB/fs" 2>/dev/null || true

  log "clamav, sem rede"
  set +e
  docker run --rm --network none -u "$UG" --cap-drop ALL --security-opt no-new-privileges \
    -v "$CACHE/clamav":/var/lib/clamav:ro -v "$TRAB/fs":/scan:ro --entrypoint clamscan "$IMG_CLAMAV" \
    -r -i --max-filesize=2000M --max-scansize=4000M --alert-exceeds-max=no /scan > "$d/clamav.txt" 2>&1
  echo $? > "$d/clamav.codigo"
  set -e

  log "heurísticas"
  {
    echo "## extracao"; [[ -n "$erros_tar" ]] && printf '%s\n' "$erros_tar"
    echo "## setuid"; tar -tvf "$TRAB/fs.tar" | awk '$1 ~ /^-..[sS]|^-.....[sS]/ {print $1, $NF}'
    echo "## ld-so-preload"; [[ -s "$TRAB/fs/etc/ld.so.preload" ]] && cat "$TRAB/fs/etc/ld.so.preload"
    echo "## cron"; (cd "$TRAB/fs" && find ./etc/cron* ./var/spool/cron -type f 2>/dev/null) || true
    echo "## executaveis-temporarios"; (cd "$TRAB/fs" && find ./tmp ./var/tmp ./dev/shm -type f 2>/dev/null) || true
    echo "## executaveis-ocultos"
    (cd "$TRAB/fs" && find . \( -path ./proc -o -path ./.dockerenv \) -prune -o -type f -perm -u+x -path '*/.*' -print 2>/dev/null) || true
    echo "## minerador-backdoor"
    (cd "$TRAB/fs" && grep -rIlaE 'stratum\+tcp|xmrig|cryptonight|minexmr|nicehash|/dev/tcp/[0-9]|bash -i >& ' . 2>/dev/null \
      | grep -vE '^\./usr/(share/(doc|man)|lib/python3[^/]*/test)/') || true
    echo "## usuarios-com-shell"; grep -vE '(nologin|/false|/sync)$' "$TRAB/fs/etc/passwd" 2>/dev/null || true
  } > "$d/heuristicas.txt"
  rm -rf "$TRAB/fs" "$TRAB/fs.tar"
}

veredito() { # <imagem> <producao:sim|nao>
  local img=$1 d; d="$SAIDA/$(nome_pasta "$1")"
  local flag=(); [[ $2 == sim ]] && flag=(--producao)
  local dig=(); [[ $img == *@sha256:* ]] && dig=(--digest "${img##*@}")   # local: o auditor usa o ID
  docker run --rm --network none -u "$UG" --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v "$RAIZ":/src:ro -v "$SAIDA":"$SAIDA" -w /src "$IMG_GOLANG" \
    /src/auditoria/bin/auditor veredito --artefato "${img%%@*}" "${dig[@]}" "${flag[@]}" \
    --excecoes /src/auditoria/excecoes.json "$d"
}

