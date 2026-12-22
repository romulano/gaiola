-- Migração inicial (PLANO.md, seção 3). As configs de texto ficam aqui de propósito: a coluna
-- trecho.busca é GENERATED STORED e trocar a config depois reescreve a tabela e o índice GIN.

CREATE EXTENSION IF NOT EXISTS vector;

-- 'simple' sem stopwords de português e inglês: palavras e identificadores sem stemming, e
-- descarta "o", "de", "the" (senão o operador OU da seção 4 casaria com quase tudo).
CREATE TEXT SEARCH DICTIONARY gaiola_stop_pt (TEMPLATE = simple, STOPWORDS = portuguese, ACCEPT = false);
CREATE TEXT SEARCH DICTIONARY gaiola_stop_en (TEMPLATE = simple, STOPWORDS = english);
CREATE TEXT SEARCH CONFIGURATION gaiola_simples (COPY = simple);
ALTER TEXT SEARCH CONFIGURATION gaiola_simples
  ALTER MAPPING FOR asciiword, word, numword, asciihword, hword, numhword,
                    hword_asciipart, hword_part, hword_numpart
  WITH gaiola_stop_pt, gaiola_stop_en;

-- 'portuguese' com stemming, sem as stopwords de inglês: o 'portuguese' puro indexaria
-- "the", "is", "of" dos textos em inglês técnico.
CREATE TEXT SEARCH DICTIONARY gaiola_stop_en_filtro (TEMPLATE = simple, STOPWORDS = english, ACCEPT = false);
CREATE TEXT SEARCH CONFIGURATION gaiola_pt (COPY = portuguese);
ALTER TEXT SEARCH CONFIGURATION gaiola_pt
  ALTER MAPPING FOR asciiword, word, asciihword, hword, hword_asciipart, hword_part
  WITH gaiola_stop_en_filtro, portuguese_stem;

-- OU lógico entre os termos da consulta (separados por espaço); cada termo vira uma frase
-- (phraseto_tsquery), então "CVE-2026-109618" exige os lexemas 'cve' <-> '-2026' <-> '-109618'
-- adjacentes. Termo que só tem stopwords some. O texto do usuário nunca passa pela sintaxe de
-- tsquery: quem cita os lexemas é o próprio Postgres.
CREATE FUNCTION gaiola_tsquery_ou(cfg regconfig, consulta text) RETURNS tsquery
LANGUAGE sql IMMUTABLE STRICT AS $$
  SELECT coalesce(string_agg('(' || f::text || ')', ' | '), '')::tsquery
  FROM (SELECT phraseto_tsquery(cfg, termo) AS f
        FROM regexp_split_to_table(consulta, '\s+') AS termo) s
  WHERE numnode(f) > 0
$$;

CREATE TABLE colecao (
  nome            text PRIMARY KEY CHECK (nome ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),  -- sem '/'
  descricao       text NOT NULL DEFAULT '',
  config          jsonb NOT NULL DEFAULT '{}', -- chunking, top_k, pesos, similaridade_minima (seção 6)
  criada_em       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE documento (
  id              bigserial PRIMARY KEY,
  colecao         text NOT NULL REFERENCES colecao(nome),
  subcolecao      text NOT NULL DEFAULT ''     -- '' = base da coleção; 'missao:T-42' = isolada
                  CHECK (subcolecao = '' OR subcolecao ~ '^[a-z0-9][a-zA-Z0-9._:@-]{0,127}$'),
  id_externo      text NOT NULL                -- id no serviço de origem (único na coleção), sem '/'
                  CHECK (id_externo ~ '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,199}$'),
  titulo          text NOT NULL,
  categorias      text[] NOT NULL DEFAULT '{}',
  fonte_url       text,
  metadados       jsonb NOT NULL DEFAULT '{}', -- severidade, cve, versão, alvo…
  hash_conteudo   text NOT NULL,               -- sha256 de título + texto (o que entra no embedding)
  modelo_embedding text NOT NULL,              -- 'bge-m3:567m'
  atualizado_em   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (colecao, id_externo)
);

-- Texto original, guardado para reindexar sem pedir recarga aos serviços (seção 9).
CREATE TABLE documento_texto (
  documento_id    bigint PRIMARY KEY REFERENCES documento(id) ON DELETE CASCADE,
  texto           text NOT NULL
);

CREATE TABLE trecho (
  id              bigserial PRIMARY KEY,
  documento_id    bigint NOT NULL REFERENCES documento(id) ON DELETE CASCADE,
  colecao         text NOT NULL,               -- duplicado de propósito: filtro sem JOIN
  subcolecao      text NOT NULL DEFAULT '',    -- idem; atualizado junto com o documento
  categorias      text[] NOT NULL DEFAULT '{}',-- idem
  ordem           int NOT NULL,                -- posição no documento
  secao           text NOT NULL DEFAULT '',    -- título da seção de onde veio
  conteudo        text NOT NULL,
  embedding       vector(1024) NOT NULL,
  busca           tsvector GENERATED ALWAYS AS (
                    setweight(to_tsvector('gaiola_pt', coalesce(secao,'')), 'A') ||
                    to_tsvector('gaiola_pt', conteudo) ||
                    to_tsvector('gaiola_simples', conteudo)  -- identificadores e inglês sem stemming
                  ) STORED
);

CREATE INDEX trecho_embedding_hnsw ON trecho USING hnsw (embedding vector_cosine_ops);
CREATE INDEX trecho_busca_gin      ON trecho USING gin (busca);
CREATE INDEX trecho_par            ON trecho ((colecao || '/' || subcolecao));  -- a expressão exata do filtro (seção 4)
CREATE INDEX trecho_categorias     ON trecho USING gin (categorias);
CREATE INDEX trecho_documento      ON trecho (documento_id);  -- troca de trechos e CASCADE
CREATE INDEX documento_subcolecao  ON documento (colecao, subcolecao);  -- DELETE e listagem de subcoleção

-- Toda consulta é registrada: é daqui que sai o dataset de avaliação (seção 7).
CREATE TABLE consulta_log (
  id              bigserial PRIMARY KEY,
  chamador        text NOT NULL,
  escopo          text[] NOT NULL,
  subcolecao      text NOT NULL DEFAULT '',
  consulta        text NOT NULL,
  modo            text NOT NULL,
  parametros      jsonb NOT NULL,              -- efetivamente usados: pesos, top_k, similaridade_minima,
                                               -- textual_operador, modo, origem da config (seção 6)
  resultado       jsonb NOT NULL,              -- ids dos trechos com similaridade, ranks e score
  latencia_ms     int NOT NULL,
  criado_em       timestamptz NOT NULL DEFAULT now()
);
