# Gaiola: manual de implementação e uso

> Os tokens **não** ficam neste manual: eles são gerados por `make configurar` e guardados no
> `.env` (fora do git, permissão 600). Veja com `make token`. Se um vazar, troque-o (seção 2.2).

---

## 1. O que é a Gaiola

A Gaiola é um **serviço de RAG** (*retrieval-augmented generation*) único, compartilhado entre os
seus serviços. Ela guarda textos (técnicas, experiências, CVEs, fatos de missão, laudos) e, quando
um agente pergunta algo, devolve os **trechos mais relevantes** para ele colocar no prompt antes de
responder. Ela não gera texto nem conversa: **só guarda e busca**.

O que ela faz:

- **Uma "RAG" por serviço.** Cada serviço tem a sua **coleção** (`cangaceiro`, `batedor`, …) e só
  lê e escreve no que o token dele permite.
- **Subcategoria por missão.** Dentro de uma coleção, uma **subcoleção** (ex.: `missao:T-42`)
  isola o material de uma missão: uma busca na `missao:T-42` **nunca** traz nada da `missao:T-41`,
  e uma busca normal na coleção **nunca** traz nada de missão nenhuma.
- **RAG geral.** O painel pode buscar em todas as coleções de uma vez (a **visão geral**), sempre
  sem as subcoleções.
- **Coleção `comum`.** Metodologia e referências que valem para todos; entra nas buscas de
  quem tem permissão.
- **Busca híbrida.** Cada pergunta é buscada de dois jeitos e os resultados são fundidos:
  - **semântica** (por significado, com o modelo `bge-m3`): acha "como burlar o login" num texto
    que fala de "injeção de SQL no formulário de autenticação";
  - **textual** (por palavra exata, com o full-text do Postgres): acha `CVE-2026-109618`
    exatamente, sem confundir com `CVE-2026-1096`.
- **Tudo registrado.** Toda consulta fica em `consulta_log` (quem, o quê, o que voltou e com que
  parâmetros), base para a avaliação de qualidade.

### Como ela é montada

| peça | o que é |
|---|---|
| `gaiola` | a API, em Go (imagem `scratch`, só o binário). Porta `127.0.0.1:8080` |
| `postgres` | PostgreSQL 17 + pgvector 0.8.7: guarda documentos, trechos, vetores e o índice de texto |
| `ollama` | roda o modelo de embedding `bge-m3:567m` na GPU. **Só embeddings**, sem chat |

Os três rodam em Docker. Postgres e Ollama ficam numa rede **sem internet**; só a `gaiola`
publica porta, e só em `127.0.0.1`. As imagens são construídas aqui e auditadas (Trivy, ClamAV,
heurísticas) antes de rodar; detalhes no `README.md`, seção "Segurança da cadeia de suprimentos".

### Glossário rápido

| termo | significado |
|---|---|
| **coleção** | a "RAG" de um serviço (`cangaceiro`, `batedor`, `comum`) |
| **base da coleção** | os documentos da coleção que não estão em subcoleção nenhuma |
| **subcoleção** | um compartimento isolado dentro da coleção, ex. `missao:T-42`, `alvo:laravel.framework@v11.9.0` |
| **categoria** | etiqueta livre do documento (`tecnica`, `cve`, `fato`…), usada como filtro na busca |
| **documento** | o que você envia (título + texto). A Gaiola guarda o texto original |
| **trecho** | pedaço do documento que vira vetor e entra na busca. Um documento pode virar vários trechos |
| **visão geral** | busca em todas as coleções que o token lê, só nas bases |

---

## 2. Tokens

Todo pedido (menos `/v1/saude`) leva o cabeçalho `Authorization: Bearer <token>`.

| chamador | token (variável do `.env`) | lê | escreve | visão geral | admin |
|---|---|---|---|---|---|
| **cangaceiro** | `GAIOLA_TOKEN_CANGACEIRO` | `cangaceiro`, `comum` | `cangaceiro` | não | não |
| **batedor** | `GAIOLA_TOKEN_BATEDOR` | `batedor`, `comum` | `batedor` | não | não |
| **painel** | `GAIOLA_TOKEN_PAINEL` | todas | nada | **sim** | não |
| **admin** | `GAIOLA_TOKEN_ADMIN` | todas | todas | sim | **sim** (cria e ajusta coleções) |

Para os exemplos deste manual, carregue as variáveis no shell (na pasta do projeto):

```bash
export GAIOLA=http://127.0.0.1:8080
export TK_CANGACEIRO=$(grep ^GAIOLA_TOKEN_CANGACEIRO= .env | cut -d= -f2)
export TK_BATEDOR=$(grep ^GAIOLA_TOKEN_BATEDOR= .env | cut -d= -f2)
export TK_PAINEL=$(grep ^GAIOLA_TOKEN_PAINEL= .env | cut -d= -f2)
export TK_ADMIN=$(grep ^GAIOLA_TOKEN_ADMIN= .env | cut -d= -f2)
```

`make token` mostra os tokens atuais (lidos do `.env`).

### 2.1 Onde as permissões ficam

- **Tokens:** no `.env`, uma linha `GAIOLA_TOKEN_<CHAMADOR>=` por chamador (mínimo 32 caracteres).
- **Permissões:** no `acesso.json`:

```json
{
  "chamadores": {
    "cangaceiro": { "le": ["cangaceiro", "comum"], "escreve": ["cangaceiro"] },
    "batedor":    { "le": ["batedor", "comum"],    "escreve": ["batedor"] },
    "painel":     { "le": ["*"], "escreve": [], "geral": true },
    "admin":      { "le": ["*"], "escreve": ["*"], "geral": true, "admin": true }
  }
}
```

Campo desconhecido no `acesso.json` impede a subida (proteção contra erro de digitação).
Chamador sem token no `.env` fica desativado.

### 2.2 Trocar um token ou criar um chamador novo

```bash
# 1. gere um token novo
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; echo
# 2. troque a linha no .env (ou crie GAIOLA_TOKEN_NOVOSERVICO=...)
# 3. para um chamador novo: acrescente-o no acesso.json e a variável no compose.yaml
#    (environment do serviço gaiola: GAIOLA_TOKEN_NOVOSERVICO: ${GAIOLA_TOKEN_NOVOSERVICO:-})
# 4. reinicie
make parar && make subir
```

---

## 3. Implementação e operação

Tudo roda em container; o host só precisa de **Docker** e **make**. Todos os comandos são rodados
na pasta do projeto.

### 3.1 Estado atual

Já está tudo feito e no ar: imagens auditadas e travadas, modelo auditado, stack saudável,
coleções `cangaceiro`, `batedor` e `comum` criadas. Para o dia a dia, veja 3.3.

### 3.2 Instalação do zero (outra máquina, ou depois de perder as imagens)

```bash
make configurar          # cria .env (senha e tokens aleatórios) e acesso.json
                         # depois edite GAIOLA_DADOS_HOST no .env (pasta dos dados)
make auditar-imagens     # audita as imagens de terceiros (cosign, Trivy, ClamAV, heurísticas)
make travar              # grava no auditoria/aprovadas.lock só o que foi aprovado
make imagens             # gera a base Debian, constrói gaiola-postgres, gaiola-ollama e gaiola,
                         # audita as quatro com a regra de produção e trava pelo ID
make modelo              # baixa o bge-m3:567m e audita (sha256, GGUF, ClamAV)
make travar RELATORIO=auditoria/modelo/<data>
make subir               # sobe a stack (confere locks, modelo e imagens antes)
make diagnostico         # prova ponta a ponta com o modelo real
```

Depois, crie as coleções (seção 4.3). Tempo total: ~1h30, dominado pelo ClamAV na imagem do
Ollama (vários GB de bibliotecas CUDA).

> Os dados do Docker e do containerd precisam estar num disco com espaço: as imagens somam
> dezenas de GB durante o build.

### 3.3 Dia a dia

| comando | o que faz |
|---|---|
| `make subir` | sobe a stack. Recusa imagem ou modelo que não estejam aprovados no lock |
| `make parar` | derruba a stack (os dados ficam em `GAIOLA_DADOS_HOST`) |
| `make logs` | acompanha os logs dos três containers |
| `make diagnostico` | teste ponta a ponta: cria uma coleção temporária, ingere, busca em cada modo, testa o isolamento de missão e apaga tudo |
| `make token` | mostra os tokens |
| `make verificar` | formato, vet, testes de unidade e de integração (sem GPU nem modelo) |
| `make imagens` | reconstrói e reaudita as imagens próprias. A base Debian é refeita se tiver mais de 7 dias (correções de segurança). Rode semanalmente |

### 3.4 Onde ficam as coisas

| o quê | onde |
|---|---|
| dados do Postgres e do Ollama | `dados/` (definido por `GAIOLA_DADOS_HOST` no `.env`) |
| senha e tokens | `.env` (permissão 600, fora do git) |
| permissões | `acesso.json` |
| imagens de terceiros aprovadas | `auditoria/aprovadas.lock` |
| imagens próprias aprovadas | `auditoria/proprias.lock` |
| relatórios de auditoria | `auditoria/imagens/`, `auditoria/proprias/`, `auditoria/modelo/` |

### 3.5 Padrões globais de busca (`.env`)

Valem só quando a busca cobre a visão geral ou mais de uma coleção não-`comum`. Nos outros casos
vale a config da coleção (4.3).

| variável | padrão | o que é |
|---|---|---|
| `GAIOLA_BUSCA_TOP_K` | 6 | quantos trechos voltam |
| `GAIOLA_BUSCA_PESO_SEMANTICO` | 1.0 | peso do lado semântico na fusão |
| `GAIOLA_BUSCA_PESO_TEXTUAL` | 1.0 | peso do lado textual na fusão |
| `GAIOLA_BUSCA_SIMILARIDADE_MINIMA` | 0.5 | similaridade mínima para um trecho entrar pelo lado semântico |
| `GAIOLA_BUSCA_TEXTUAL_OPERADOR` | `ou` | `ou`: basta um termo; `e`: todos os termos |

---

## 4. Como usar cada item da API

Base: `http://127.0.0.1:8080`. Corpo sempre em JSON. Campo desconhecido no corpo é recusado com
400.

| método e rota | quem | para quê |
|---|---|---|
| `GET /v1/saude` | qualquer um, sem token | estado do banco e do embedding |
| `GET /v1/colecoes` | qualquer token | lista as coleções que o token lê |
| `POST /v1/colecoes` | admin | cria coleção |
| `PATCH /v1/colecoes/{c}` | admin | ajusta a config de uma coleção |
| `PUT /v1/colecoes/{c}/documentos/{id}` | quem escreve em `c` | grava ou atualiza um documento |
| `POST /v1/colecoes/{c}/documentos:lote` | quem escreve em `c` | grava até 1000 documentos |
| `DELETE /v1/colecoes/{c}/documentos/{id}` | quem escreve em `c` | apaga um documento |
| `GET /v1/colecoes/{c}/documentos` | quem escreve em `c` | lista todos os documentos, com metadados (4.6.1) |
| `GET /v1/colecoes/{c}/subcolecoes` | quem lê `c` | lista as subcoleções e quantos documentos têm |
| `DELETE /v1/colecoes/{c}/subcolecoes/{s}` | quem escreve em `c` | apaga uma subcoleção inteira |
| `POST /v1/buscar` | qualquer token | busca |

### 4.1 Saúde

```bash
curl -s $GAIOLA/v1/saude
# {"banco":"ok","embedding":"ok"}      → HTTP 200
# {"banco":"ok","embedding":"indisponivel"} → HTTP 503
```

### 4.2 Listar coleções

```bash
curl -s $GAIOLA/v1/colecoes -H "Authorization: Bearer $TK_CANGACEIRO"
```

Devolve só as que o token lê, com número de documentos, número de trechos e config.

### 4.3 Criar e ajustar coleções (admin)

**Criar** (as três principais já existem):

```bash
curl -s -X POST $GAIOLA/v1/colecoes -H "Authorization: Bearer $TK_ADMIN" \
  -H 'Content-Type: application/json' \
  -d '{"nome":"novoservico","descricao":"RAG do serviço novo","config":{"estrategia":"registro"}}'
```

- `nome`: minúsculas, números, `-` e `_`, até 63 caracteres (`^[a-z0-9][a-z0-9_-]{0,62}$`).
- `config`: opcional; o que faltar usa o padrão.
- Coleção não pode ser apagada pela API (de propósito).

**Ajustar** (só os campos enviados mudam):

```bash
curl -s -X PATCH $GAIOLA/v1/colecoes/batedor -H "Authorization: Bearer $TK_ADMIN" \
  -H 'Content-Type: application/json' -d '{"peso_textual":1.5,"top_k":8}'
```

**Campos da config:**

| campo | padrão | o que é |
|---|---|---|
| `estrategia` | `por_secao` | como o texto vira trechos: `registro` (o documento inteiro é um trecho; bom para itens curtos, como técnica, CVE e fato) ou `por_secao` (quebra nos títulos Markdown `#`; bom para laudos e guias) |
| `chunk_tokens` | 500 | tamanho alvo do trecho no `por_secao` (tokens estimados por caracteres/4) |
| `chunk_sobreposicao` | 60 | sobreposição entre trechos vizinhos |
| `registro_teto_tokens` | 1000 | documento `registro` maior que isso cai automaticamente para `por_secao` |
| `top_k` | 6 | quantos trechos voltam |
| `peso_semantico`, `peso_textual` | 1.0 | pesos da fusão. Mais peso textual favorece identificadores (nomes de função, CVE) |
| `similaridade_minima` | 0.5 | similaridade mínima (cosseno, de -1 a 1) para entrar pelo lado semântico. **Calibrar na avaliação (F4)**, não no chute |
| `textual_operador` | `ou` | `ou` ou `e` |
| `score_minimo` | `null` | corte opcional no score final; `null` = desligado |

Configuração atual: `cangaceiro` e `batedor` com `registro`, `comum` com `por_secao`; o resto no
padrão.

Mudou `estrategia` ou `chunk_*`? Os documentos já gravados só mudam quando reindexados:
`docker exec gaiola-gaiola-1 gaiola reindexar --colecao <nome>` (seção 6).

### 4.4 Gravar um documento (PUT)

```bash
curl -s -X PUT $GAIOLA/v1/colecoes/cangaceiro/documentos/fato:T-42:jenkins \
  -H "Authorization: Bearer $TK_CANGACEIRO" -H 'Content-Type: application/json' \
  -d '{
    "titulo": "Jenkins exposto",
    "texto": "A porta 8080 do alvo responde com o painel do Jenkins sem autenticação.",
    "subcolecao": "missao:T-42",
    "categorias": ["fato"],
    "fonte_url": null,
    "metadados": {"severidade": "alta", "porta": 8080}
  }'
# {"id_externo":"fato:T-42:jenkins","estado":"criado","trechos":1}
```

| campo | obrigatório | o que é |
|---|---|---|
| `{id}` na rota | sim | **id do documento no seu serviço**, único na coleção. Letras, números e `. _ : @ -`, até 200, sem `/`. Reenviar com o mesmo id **atualiza** |
| `titulo` | sim | até 1000 bytes. Entra no embedding |
| `texto` | sim | o conteúdo. Para `por_secao`, use títulos Markdown (`# Seção`) |
| `subcolecao` | não | vazio = base da coleção; `missao:T-42` = isolado na missão. Minúsculas no início, depois letras, números e `. _ : @ -`, até 128 |
| `categorias` | não | lista de etiquetas para filtrar na busca |
| `fonte_url` | não | link de origem, devolvido na busca |
| `metadados` | não | objeto JSON livre (CVE, severidade, versão…), guardado e não buscado |
| `estrategia` | não | sobrepõe a da coleção só para este documento |

**O campo `estado` da resposta:**

| estado | HTTP | o que aconteceu |
|---|---|---|
| `criado` | 201 | documento novo |
| `reindexado` | 200 | título ou texto mudou: trechos e vetores refeitos |
| `metadados` | 200 | só subcoleção, categorias, `fonte_url` ou metadados mudaram: atualizado **sem** recalcular vetores (barato). Mudar a subcoleção **move** o documento de missão |
| `inalterado` | 200 | igual ao que já estava: nada feito |

Então pode reenviar à vontade: só o que mudou custa embedding.

### 4.5 Gravar em lote

```bash
curl -s -X POST "$GAIOLA/v1/colecoes/cangaceiro/documentos:lote" \
  -H "Authorization: Bearer $TK_CANGACEIRO" -H 'Content-Type: application/json' \
  -d '{"documentos":[
        {"id_externo":"tecnica:sqli-login","titulo":"Injeção de SQL no login","texto":"…","categorias":["conhecimento"]},
        {"id_externo":"kev:CVE-2026-109618","titulo":"CVE-2026-109618 (PHP)","texto":"…","categorias":["intel-kev"],"metadados":{"cves":["CVE-2026-109618"]}}
      ]}'
# {"falhas":0,"resultados":[{"id_externo":"tecnica:sqli-login","estado":"criado","trechos":1}, …]}
```

- De 1 a 1000 documentos por chamada; corpo até 64 MiB. Aqui o `id_externo` vai **no corpo**.
- Cada documento é gravado independente: se algum falhar, os outros entram e a resposta vem com
  **HTTP 207**, `falhas > 0` e o `erro` de cada um que falhou.

### 4.6 Apagar um documento

```bash
curl -s -X DELETE $GAIOLA/v1/colecoes/cangaceiro/documentos/fato:T-42:jenkins \
  -H "Authorization: Bearer $TK_CANGACEIRO"
# HTTP 204
```

### 4.6.1 Listar documentos

```bash
curl -s "$GAIOLA/v1/colecoes/cangaceiro/documentos?limite=500&apos=0" -H "Authorization: Bearer $TK_CANGACEIRO"
# {"documentos":[{"id_externo":"…","titulo":"…","subcolecao":"","categorias":[…],"fonte_url":null,"metadados":{…}}],"proximo":512}
```

Para o serviço dono reabrir a própria base. Traz a coleção inteira, **inclusive as subcoleções**, por isso
exige permissão de **escrita**: o painel recebe 403. Não traz o `texto`. `limite` de 1 a 1000 (padrão 500);
repita com `apos` = `proximo` até `proximo` vir 0.

### 4.7 Subcoleções: listar e apagar

```bash
curl -s $GAIOLA/v1/colecoes/cangaceiro/subcolecoes -H "Authorization: Bearer $TK_CANGACEIRO"
# [{"subcolecao":"missao:T-42","documentos":12}]

# fim da missão: apaga tudo da missão, sem tocar nas outras nem na base
curl -s -X DELETE $GAIOLA/v1/colecoes/cangaceiro/subcolecoes/missao:T-42 \
  -H "Authorization: Bearer $TK_CANGACEIRO"
# {"documentos_apagados":12}
```

### 4.8 Buscar

```bash
curl -s -X POST $GAIOLA/v1/buscar -H "Authorization: Bearer $TK_CANGACEIRO" \
  -H 'Content-Type: application/json' \
  -d '{"consulta":"painel de automação sem login","subcolecao":"missao:T-42","top_k":3}'
```

**Campos do pedido:**

| campo | padrão | o que é |
|---|---|---|
| `consulta` | obrigatório | a pergunta, até 4000 bytes |
| `colecoes` | `[]` | em quais coleções buscar. Vazio = as coleções que o token lê (veja os modos abaixo) |
| `subcolecao` | `""` | busca **só** dentro dessa subcoleção |
| `incluir_base` | `false` | com `subcolecao`: soma a base da coleção à missão |
| `incluir_comum` | `true` | soma a coleção `comum` (se o token a lê) |
| `geral` | `false` | visão geral: todas as coleções que o token lê, só as bases (exige permissão `geral`) |
| `categorias` | `[]` | só trechos com pelo menos uma dessas categorias |
| `modo` | `hibrido` | `hibrido`, `semantico` ou `textual` |
| `top_k` | da coleção | de 1 a 100; prevalece sobre a config |

**A resposta:**

```json
{
  "trechos": [
    {
      "id": 5,
      "colecao": "cangaceiro",
      "subcolecao": "missao:T-42",
      "documento": {"id_externo": "fato:T-42:jenkins", "titulo": "Jenkins exposto", "fonte_url": null},
      "secao": "",
      "conteudo": "A porta 8080 do alvo responde com o painel do Jenkins sem autenticação.",
      "categorias": ["fato"],
      "similaridade": 0.52,
      "rank_semantico": 1,
      "rank_textual": null,
      "score": 0.0164
    }
  ],
  "parametros": {"modo": "hibrido", "top_k": 3, "peso_semantico": 1, "peso_textual": 1,
                 "similaridade_minima": 0.5, "textual_operador": "ou", "score_minimo": null,
                 "origem": "colecao:cangaceiro"},
  "consulta_id": 9,
  "latencia_ms": 41
}
```

| campo | como ler |
|---|---|
| `trechos` | em ordem de relevância. Lista vazia = nada relevante (**não** invente contexto) |
| `similaridade` | cosseno com a pergunta (0 a 1 na prática). `null` no modo textual |
| `rank_semantico`, `rank_textual` | posição em cada lado; `null` = não veio por aquele lado |
| `score` | score final da fusão (RRF). Serve para ordenar, não como "porcentagem de certeza" |
| `parametros` | a config que **realmente** valeu e de onde veio (`colecao:<nome>` ou `global`) |
| `consulta_id` | id no `consulta_log`, para auditoria e avaliação |

---

## 5. Os modos de busca

### 5.1 Modos de escopo: onde buscar

O escopo é decidido pelo **token e pelos campos do pedido, nunca pelo LLM**. O código do serviço
preenche `subcolecao` (ex.: com o id da tarefa); o modelo não escolhe.

| # | modo | pedido | o que entra |
|---|---|---|---|
| 1 | **minha coleção** | `{"consulta":"…"}` com o token do cangaceiro | base do `cangaceiro` + `comum` |
| 2 | **minha coleção sem comum** | `{"consulta":"…","incluir_comum":false}` | só a base do `cangaceiro` |
| 3 | **coleção explícita** | `{"consulta":"…","colecoes":["cangaceiro"]}` | base do `cangaceiro` + `comum` |
| 4 | **missão isolada** | `{"consulta":"…","subcolecao":"missao:T-42"}` | **só** a `missao:T-42`. Nem a base nem a `comum`, mesmo com `incluir_comum:true` |
| 5 | **missão + base** | `{"consulta":"…","subcolecao":"missao:T-42","incluir_base":true}` | `missao:T-42` + base do `cangaceiro` + `comum` (tire com `incluir_comum:false`). Outras missões nunca |
| 6 | **visão geral** (painel) | `{"consulta":"…","geral":true}` com o token do painel | bases de **todas** as coleções. Nenhuma subcoleção |
| 7 | **filtro por categoria** | qualquer um acima + `"categorias":["intel-kev"]` | só trechos com essa categoria |

Exemplos por modo:

```bash
# 1. Cangaceiro: a "RAG do cangaceiro"
curl -s -X POST $GAIOLA/v1/buscar -H "Authorization: Bearer $TK_CANGACEIRO" \
  -d '{"consulta":"como explorar Jenkins sem autenticação"}'

# 4. Só o que foi achado nesta missão
curl -s -X POST $GAIOLA/v1/buscar -H "Authorization: Bearer $TK_CANGACEIRO" \
  -d '{"consulta":"serviços expostos","subcolecao":"missao:T-42"}'

# 5. A missão e o conhecimento geral do Cangaceiro juntos
curl -s -X POST $GAIOLA/v1/buscar -H "Authorization: Bearer $TK_CANGACEIRO" \
  -d '{"consulta":"Jenkins exposto, o que fazer","subcolecao":"missao:T-42","incluir_base":true}'

# 6. Painel: a "RAG geral"
curl -s -X POST $GAIOLA/v1/buscar -H "Authorization: Bearer $TK_PAINEL" \
  -d '{"consulta":"CVE-2026-109618","geral":true}'

# 6b. Painel olhando uma coleção específica (o painel não tem coleção própria: sempre informe)
curl -s -X POST $GAIOLA/v1/buscar -H "Authorization: Bearer $TK_PAINEL" \
  -d '{"consulta":"CVE-2026-109618","colecoes":["batedor"]}'

# 7. Só inteligência KEV
curl -s -X POST $GAIOLA/v1/buscar -H "Authorization: Bearer $TK_CANGACEIRO" \
  -d '{"consulta":"PHP remoto","categorias":["intel-kev"]}'
```

**Combinações recusadas (400), para não haver ambiguidade:**

- `subcolecao` com duas coleções não-`comum` em `colecoes` (a missão precisa de uma coleção-alvo);
- `subcolecao` com token sem coleção própria e sem `colecoes` (ex.: painel);
- `geral: true` com `subcolecao` (a visão geral nunca inclui missões);
- `incluir_base` sem `subcolecao`;
- token que lê tudo (painel/admin) sem `colecoes` e sem `geral` (informe o que quer).

### 5.2 Modos de busca: como buscar (`modo`)

| modo | como funciona | quando usar |
|---|---|---|
| `hibrido` (padrão) | semântica + textual, fundidas por RRF | quase sempre: pega tanto paráfrase quanto termo exato |
| `semantico` | só por significado (bge-m3) | perguntas em linguagem natural, conceitos, "como fazer X" |
| `textual` | só por palavra (full-text do Postgres), sem chamar o modelo | identificadores exatos: CVE, CWE, nome de função, nome de pacote. Mais rápido |

Detalhes do textual:

- Cada termo da consulta é tratado como **frase exata**: `CVE-2026-109618` exige a sequência
  inteira; `CVE-2026-1096` **não** casa com ele, nem `CWE-79` com `CWE-798`.
- Stopwords de português e inglês são ignoradas (`o`, `de`, `the`, `is`…). Uma consulta só de
  stopwords volta vazia.
- Operador `ou` (padrão da coleção): basta um termo casar. Operador `e`: todos precisam casar.
  Ajuste por coleção com `textual_operador` (4.3).

### 5.3 Corte de relevância

Um trecho só entra pelo lado semântico se a `similaridade` for ≥ `similaridade_minima` (padrão
0.5). Por isso uma pergunta sem relação com a base volta **vazia** em vez de trazer lixo. O valor
inicial é provisório: o número certo sai da avaliação (F4). Na integração, use a
`similaridade_minima` que vem em `parametros` para decidir o que injetar no prompt.

---

## 6. Modos por serviço: como cada um deve usar

### Cangaceiro (token `cangaceiro`)

| material | onde gravar | `id` sugerido | categorias |
|---|---|---|---|
| conhecimento (técnicas) | base `cangaceiro` | `conhecimento:<id>` | `conhecimento` + Category/Tags |
| experiência | base `cangaceiro` | `experiencia:<id>` | `experiencia` |
| inteligência (CISA KEV, exploit-db, avisos) | base `cangaceiro` | `kev:<CVE>`, `exploit:<id>` | `intel-kev`, `intel-exploit`, `intel-aviso`; CVEs em `metadados.cves` |
| fatos e achados da missão | subcoleção `missao:<task_id>` | `fato:<task_id>:<n>` | `fato`, `achado` |

Fluxo de uma missão:

1. Durante a missão, grave fatos e achados com `"subcolecao":"missao:<task_id>"`.
2. Para raciocinar sobre a missão: busque com `subcolecao` (modo 4) ou com `incluir_base` (modo 5)
   para juntar conhecimento e experiência.
3. No fim: o que vale para outras missões passa pelo curador e é regravado **na base**; depois
   `DELETE /v1/colecoes/cangaceiro/subcolecoes/missao:<task_id>`.

### Batedor (token `batedor`)

| material | onde gravar | categorias |
|---|---|---|
| advisories, correções | base `batedor` | `advisory`, `correcao` |
| hipóteses refutadas de um alvo | subcoleção `alvo:<alvo>@<tag>`, com `/` trocado por `.` (ex.: `alvo:laravel.framework@v11.9.0`) | `hipotese-refutada` |
| laudos e roteiros | base `batedor`, estratégia `por_secao` | `laudo`, `reproducao` |
| modelo de ameaça do fornecedor | base `batedor`, estratégia `por_secao` | `modelo-ameaca` |

Para identificadores (nomes de função, pacotes), prefira `modo: textual` ou `hibrido`.

### Painel (token `painel`)

Só leitura. Use `geral: true` para a RAG geral (modo 6), ou `colecoes` para olhar uma coleção
específica (6b). Não enxerga subcoleções pela visão geral.

### Admin (token `admin`)

Cria e ajusta coleções (4.3) e escreve em qualquer coleção, inclusive na `comum`:

```bash
curl -s -X PUT $GAIOLA/v1/colecoes/comum/documentos/metodologia:owasp-wstg \
  -H "Authorization: Bearer $TK_ADMIN" -H 'Content-Type: application/json' \
  -d '{"titulo":"OWASP WSTG: visão geral","texto":"# Reconhecimento\n…\n# Autenticação\n…"}'
```

Use o admin só para administração; serviços usam o próprio token.

---

## 7. Comandos internos (CLI dentro do container)

```bash
docker exec gaiola-gaiola-1 gaiola colecao listar                 # coleções, contagens e config
docker exec gaiola-gaiola-1 gaiola colecao criar nome --descricao "…" --config '{"estrategia":"registro"}'
docker exec gaiola-gaiola-1 gaiola reindexar --colecao cangaceiro  # refaz trechos e vetores a partir do texto guardado
docker exec gaiola-gaiola-1 gaiola diagnostico                     # o mesmo do make diagnostico
docker exec gaiola-gaiola-1 gaiola saude                           # healthcheck
```

Use `reindexar` depois de mudar `estrategia`/`chunk_*` de uma coleção, ou de trocar o modelo de
embedding. Os serviços não precisam reenviar nada: a Gaiola guarda o texto original.

---

## 8. Erros

| HTTP | quando |
|---|---|
| 400 | corpo inválido, campo desconhecido, nome fora do formato, combinação de escopo ambígua (5.1), `top_k` fora de 1..100, consulta vazia |
| 401 | sem token ou token inválido |
| 403 | token sem permissão: escrever onde não pode, ler coleção alheia, `geral` sem permissão, rota de admin |
| 404 | coleção ou documento inexistente |
| 207 | lote com falha parcial (veja `resultados[].erro`) |
| 503 | `/v1/saude` com banco ou embedding fora |

Os erros vêm como `{"erro":"<motivo>"}`.

## 9. Limites

| item | limite |
|---|---|
| corpo de um pedido | 16 MiB (lote: 64 MiB) |
| documentos por lote | 1000 |
| `consulta` | 4000 bytes |
| `top_k` | 100 |
| `titulo` | 1000 bytes |
| `id` do documento | 200 caracteres, sem `/` |
| `subcolecao` | 128 caracteres |

## 10. Problemas comuns

| sintoma | o que fazer |
|---|---|
| `make subir` diz "fora do lock" ou "não é a imagem aprovada" | uma imagem mudou sem auditoria: rode `make imagens` (próprias) ou `make auditar-imagens` + `make travar` (terceiros) |
| `make subir` diz "modelo ausente" | rode `make modelo` e depois `make travar RELATORIO=auditoria/modelo/<data>` |
| `/v1/saude` com `embedding: indisponivel` | `make logs` e veja o `ollama`; `make parar && make subir` |
| busca volta vazia para algo que existe | tente `modo: textual` com o termo exato; confira se o documento está numa subcoleção (busca sem `subcolecao` não vê missões); a `similaridade_minima` pode estar alta para esse tipo de texto |
| 400 "subcolecao exige exatamente uma coleção-alvo" | informe `colecoes:["<sua coleção>"]` ou use o token do próprio serviço |
| disco cheio durante build | os dados do Docker/containerd precisam de dezenas de GB livres |
