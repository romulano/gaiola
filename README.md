<p align="center">
  <img src="img/logo.png" alt="Gaiola" width="320">
</p>

<h1 align="center">Gaiola</h1>

<p align="center">
  RAG único para vários serviços: uma coleção por serviço, isolamento por missão e uma visão geral.<br>
  Go, PostgreSQL + pgvector e bge-m3, tudo em Docker, com a cadeia de suprimentos auditada.
</p>

---

## O que é

A Gaiola é um serviço de **RAG** (*retrieval-augmented generation*) compartilhado. Ela guarda
textos (técnicas, experiências, CVEs, fatos de missão, laudos) e, quando um agente pergunta algo,
devolve os **trechos mais relevantes** para ele usar no prompt. Ela não gera texto: **guarda e
busca**.

- **Uma RAG por serviço.** Cada serviço tem a sua **coleção** e só lê e escreve no que o token
  dele permite.
- **Isolamento por missão.** Uma **subcoleção** (`missao:T-42`) isola o material de uma missão:
  a busca na `missao:T-42` nunca traz nada da `missao:T-41`, e a busca normal nunca traz missão
  nenhuma.
- **RAG geral.** Um painel busca em todas as coleções de uma vez, sempre sem as missões.
- **Coleção `comum`.** Metodologia e referências compartilhadas.
- **Busca híbrida.** Semântica (por significado, com o bge-m3) mais textual (por termo exato, com
  o full-text do Postgres), fundidas por RRF. Acha "como burlar o login" num texto sobre injeção
  de SQL **e** acha `CVE-2026-109618` sem confundir com `CVE-2026-1096`.
- **Corte de relevância.** Pergunta sem relação com a base volta vazia, em vez de trazer lixo.
- **Tudo registrado.** Toda consulta fica em `consulta_log`, base da avaliação de qualidade.

## Arquitetura

```
 serviços (Bearer token)
        │
        ▼  127.0.0.1:8080
 ┌──────────────┐   rede interna, sem internet   ┌──────────────────────────┐
 │    gaiola    │ ─────────────────────────────▶ │ postgres 17 + pgvector    │
 │ API em Go    │                                │ documentos, trechos,      │
 │ (scratch)    │ ─────────────────────────────▶ │ vetores e full-text       │
 └──────────────┘                                ├──────────────────────────┤
                                                 │ ollama + bge-m3 (GPU)     │
                                                 │ só embeddings             │
                                                 └──────────────────────────┘
```

| peça | imagem | observação |
|---|---|---|
| `gaiola` | `gaiola:dev` | `FROM scratch`, binário Go estático, usuário 1000, sistema de arquivos somente leitura |
| `postgres` | `gaiola-postgres:dev` | PostgreSQL 17 e pgvector 0.8.7 do repositório oficial (PGDG) sobre uma base Debian gerada aqui; entrypoint em Go, sem `gosu` |
| `ollama` | `gaiola-ollama:dev` | binário do Ollama sobre a mesma base Debian; só embeddings |

## Segurança da cadeia de suprimentos

Nenhuma imagem ou modelo de terceiros roda sem auditoria:

- **Terceiros**, todos fixados por `tag@sha256`:
  - assinatura do Trivy conferida pelo cosign;
  - Trivy e ClamAV sem rede;
  - heurísticas sobre o sistema de arquivos, sem executar a imagem;
  - veredito do `auditor` (Go, só biblioteca padrão) gravado em `auditoria/aprovadas.lock`.
- **Produção** são só imagens construídas aqui:
  - a base Debian sai direto do `deb.debian.org` via `mmdebstrap`, com as assinaturas conferidas;
  - passam pelas mesmas checagens com a **regra de produção**: CVE CRITICAL/HIGH com correção, segredo ou malware reprova;
  - são travadas pelo ID da imagem em `auditoria/proprias.lock`.
- **Modelo:**
  - sha256 do manifesto e do blob;
  - cabeçalho GGUF validado (arquitetura, dimensão, sem template de chat, sem tensor quantizado);
  - ClamAV.
- `make subir` recusa qualquer imagem ou modelo fora dos locks.

## Requisitos

- Docker (com o runtime `nvidia` para GPU, opcional) e `make`.
- Espaço em disco para os dados do Docker/containerd: dezenas de GB durante o build.

## Instalação

```bash
make configurar          # cria .env (senha e tokens aleatórios) e acesso.json; ajuste GAIOLA_DADOS_HOST
make auditar-imagens     # audita as imagens de terceiros
make travar              # grava no lock só o que foi aprovado
make imagens             # gera a base Debian, constrói e audita as imagens de produção
make modelo              # baixa e audita o bge-m3:567m
make travar RELATORIO=auditoria/modelo/<data>
make subir               # sobe a stack
make diagnostico         # teste ponta a ponta com o modelo real
```

## Uso diário

| comando | o que faz |
|---|---|
| `make subir` / `make parar` / `make logs` | ciclo de vida da stack |
| `make diagnostico` | ingere, busca em cada modo, testa o isolamento de missão e limpa |
| `make verificar` | gofmt, vet, testes de unidade e de integração (sem GPU nem modelo) |
| `make imagens` | reconstrói e reaudita as imagens próprias (rode semanalmente) |
| `make token` | mostra os tokens do `.env` |

## API em 30 segundos

```bash
TOKEN=...   # do .env (make token)

# gravar um fato de missão
curl -s -X PUT http://127.0.0.1:8080/v1/colecoes/cangaceiro/documentos/fato:T-42:jenkins \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"titulo":"Jenkins exposto","texto":"A porta 8080 responde com o painel do Jenkins sem autenticação.",
       "subcolecao":"missao:T-42","categorias":["fato"]}'

# buscar só dentro da missão
curl -s -X POST http://127.0.0.1:8080/v1/buscar -H "Authorization: Bearer $TOKEN" \
  -d '{"consulta":"painel de automação sem login","subcolecao":"missao:T-42"}'
```

| rota | para quê |
|---|---|
| `GET /v1/saude` | estado do banco e do embedding (sem token) |
| `GET/POST /v1/colecoes`, `PATCH /v1/colecoes/{c}` | listar, criar e ajustar coleções (criar e ajustar: admin) |
| `PUT/DELETE /v1/colecoes/{c}/documentos/{id}` | gravar/atualizar e apagar documento |
| `POST /v1/colecoes/{c}/documentos:lote` | até 1000 documentos por chamada |
| `GET/DELETE /v1/colecoes/{c}/subcolecoes[/{s}]` | listar e apagar missões |
| `POST /v1/buscar` | busca |

### Modos de busca

| onde buscar | pedido |
|---|---|
| minha coleção (+ `comum`) | `{"consulta":"…"}` |
| só a missão | `{"consulta":"…","subcolecao":"missao:T-42"}` |
| missão + base da coleção | `{"consulta":"…","subcolecao":"missao:T-42","incluir_base":true}` |
| visão geral (painel) | `{"consulta":"…","geral":true}` |
| por categoria | `+ "categorias":["intel-kev"]` |

| como buscar (`modo`) | quando usar |
|---|---|
| `hibrido` (padrão) | quase sempre |
| `semantico` | perguntas em linguagem natural |
| `textual` | identificadores exatos: CVE, CWE, nome de função ou de pacote |

O manual completo (implementação, cada rota, cada campo, cada modo e o uso por serviço) está em
[MANUAL.md](MANUAL.md). Os tokens não ficam em nenhum arquivo versionado: são gerados por
`make configurar` no `.env` (veja com `make token`).

## Estrutura

```
cmd/gaiola        API e CLI (servir, migrar, saude, colecao, reindexar, diagnostico)
cmd/auditor       veredito de imagens e do modelo, parser GGUF e locks (só biblioteca padrão)
cmd/pgentrada     entrypoint da gaiola-postgres (initdb + exec, sem root)
internal/         acesso, escopo, busca, ingestao, chunking, embedding, banco, colecao, api, auditoria
internal/integracao  testes de integração (Postgres real, embedder falso)
imagens/          Dockerfiles da gaiola-postgres e da gaiola-ollama
auditoria/        scripts de auditoria, exceções, locks e vereditos
```

## Testes

```bash
make verificar
```

Unidade com `-race` e integração com Postgres real, sem internet. Os testes de integração cobrem:

- isolamento de subcoleção, uma regra por teste;
- acesso por token;
- ingestão (reenvio igual não recalcula vetores; mover de missão não chama o modelo);
- busca semântica, textual e híbrida;
- o caso de uma missão pequena numa base grande, com controle que prova que o cenário reproduz o
  problema do índice vetorial.
