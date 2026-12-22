// Package busca faz a busca híbrida (PLANO.md, seção 4): semântica (pgvector) e textual
// (full-text) com corte por lado antes do fusion (RRF ponderado), no escopo que o pacote
// escopo resolveu. Cada combinação de modo e escopo tem a sua query, com os $n numerados só
// entre os parâmetros que ela usa.
package busca

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pgvector/pgvector-go"

	"gaiola/internal/acesso"
	"gaiola/internal/colecao"
	"gaiola/internal/config"
	"gaiola/internal/embedding"
	"gaiola/internal/escopo"
)

const (
	candidatos = 50
	kRRF       = 60
)

type Pedido struct {
	Consulta     string   `json:"consulta"`
	Colecoes     []string `json:"colecoes"`
	Subcolecao   string   `json:"subcolecao"`
	IncluirBase  bool     `json:"incluir_base"`
	Geral        bool     `json:"geral"`
	IncluirComum *bool    `json:"incluir_comum"`
	Categorias   []string `json:"categorias"`
	Modo         string   `json:"modo"`
	TopK         int      `json:"top_k"`
}

type Parametros struct {
	Modo               string   `json:"modo"`
	TopK               int      `json:"top_k"`
	PesoSemantico      float64  `json:"peso_semantico"`
	PesoTextual        float64  `json:"peso_textual"`
	SimilaridadeMinima float64  `json:"similaridade_minima"`
	TextualOperador    string   `json:"textual_operador"`
	ScoreMinimo        *float64 `json:"score_minimo"`
	Origem             string   `json:"origem"`
}

type DocumentoRef struct {
	IDExterno string  `json:"id_externo"`
	Titulo    string  `json:"titulo"`
	FonteURL  *string `json:"fonte_url"`
}

type Trecho struct {
	ID            int64        `json:"id"`
	Colecao       string       `json:"colecao"`
	Subcolecao    string       `json:"subcolecao"`
	Documento     DocumentoRef `json:"documento"`
	Secao         string       `json:"secao"`
	Conteudo      string       `json:"conteudo"`
	Categorias    []string     `json:"categorias"`
	Similaridade  *float64     `json:"similaridade"`
	RankSemantico *int64       `json:"rank_semantico"`
	RankTextual   *int64       `json:"rank_textual"`
	Score         float64      `json:"score"`
}

type Resposta struct {
	Trechos    []Trecho   `json:"trechos"`
	Parametros Parametros `json:"parametros"`
	ConsultaID int64      `json:"consulta_id"`
	LatenciaMs int64      `json:"latencia_ms"`
}

type ErroPedido struct {
	Status int
	Msg    string
}

func (e *ErroPedido) Error() string { return e.Msg }

type Servico struct {
	Pool     *pgxpool.Pool
	Emb      embedding.Embedder
	Colecoes colecao.Repo
	Global   config.Busca
}

// args numera os parâmetros na ordem em que a query os cita.
type args struct{ v []any }

func (a *args) p(x any) string { a.v = append(a.v, x); return "$" + strconv.Itoa(len(a.v)) }

func (s *Servico) Buscar(ctx context.Context, perm *acesso.Permissao, ped Pedido) (*Resposta, error) {
	inicio := time.Now()
	ped.Consulta = strings.TrimSpace(ped.Consulta)
	if ped.Consulta == "" || len(ped.Consulta) > 4000 {
		return nil, &ErroPedido{400, "consulta vazia ou com mais de 4000 bytes"}
	}
	switch ped.Modo {
	case "":
		ped.Modo = "hibrido"
	case "hibrido", "semantico", "textual":
	default:
		return nil, &ErroPedido{400, "modo deve ser hibrido|semantico|textual"}
	}
	if ped.TopK < 0 || ped.TopK > 100 {
		return nil, &ErroPedido{400, "top_k fora de 1..100"}
	}
	existentes, err := s.Colecoes.Nomes(ctx)
	if err != nil {
		return nil, err
	}
	esc, err := escopo.Resolver(perm, escopo.Pedido{Colecoes: ped.Colecoes, Subcolecao: ped.Subcolecao,
		IncluirBase: ped.IncluirBase, Geral: ped.Geral, IncluirComum: ped.IncluirComum}, existentes)
	if err != nil {
		if e, ok := err.(*escopo.Erro); ok {
			return nil, &ErroPedido{e.Status, e.Msg}
		}
		return nil, err
	}
	par, err := s.parametros(ctx, esc, ped)
	if err != nil {
		return nil, err
	}

	var vetor *pgvector.Vector
	if par.Modo != "textual" {
		vs, err := s.Emb.Embed(ctx, []string{ped.Consulta})
		if err != nil {
			return nil, err
		}
		v := pgvector.NewVector(vs[0])
		vetor = &v
	}
	sql, a, usaHNSW := montar(esc, ped, par, vetor)

	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if usaHNSW {
		if _, err := tx.Exec(ctx, `SET LOCAL hnsw.ef_search = 100`); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `SET LOCAL hnsw.iterative_scan = relaxed_order`); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('hnsw.max_scan_tuples', $1, true)`, strconv.Itoa(s.Global.HNSWMaxTuplas)); err != nil {
			return nil, err
		}
	}
	rows, err := tx.Query(ctx, sql, a.v...)
	if err != nil {
		return nil, fmt.Errorf("busca: %w", err)
	}
	trechos, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Trecho, error) {
		var t Trecho
		err := r.Scan(&t.ID, &t.RankSemantico, &t.RankTextual, &t.Score, &t.Similaridade,
			&t.Colecao, &t.Subcolecao, &t.Secao, &t.Conteudo, &t.Categorias,
			&t.Documento.IDExterno, &t.Documento.Titulo, &t.Documento.FonteURL)
		return t, err
	})
	if err != nil {
		return nil, err
	}
	tx.Rollback(ctx)
	if trechos == nil {
		trechos = []Trecho{}
	}
	resp := &Resposta{Trechos: trechos, Parametros: par, LatenciaMs: time.Since(inicio).Milliseconds()}
	resp.ConsultaID, err = s.registrar(ctx, perm.Nome, esc, ped, resp)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *Servico) parametros(ctx context.Context, esc *escopo.Resultado, ped Pedido) (Parametros, error) {
	g := s.Global
	p := Parametros{TopK: g.TopK, PesoSemantico: g.PesoSemantico, PesoTextual: g.PesoTextual,
		SimilaridadeMinima: g.SimilaridadeMinima, TextualOperador: g.TextualOperador, Origem: "global"}
	if esc.Principal != "" {
		c, err := s.Colecoes.Obter(ctx, s.Pool, esc.Principal)
		if err != nil {
			return p, err
		}
		p = Parametros{TopK: c.TopK, PesoSemantico: c.PesoSemantico, PesoTextual: c.PesoTextual,
			SimilaridadeMinima: c.SimilaridadeMinima, TextualOperador: c.TextualOperador,
			ScoreMinimo: c.ScoreMinimo, Origem: "colecao:" + esc.Principal}
	}
	if ped.TopK > 0 {
		p.TopK = ped.TopK
	}
	p.Modo = ped.Modo
	return p, nil
}

// montar escreve a query. As CTEs `cand`/`sem` (semântica) e `q`/`txt` (textual) só entram nos
// modos que as usam; o escopo escolhe a `cand`: HNSW, exata (subcoleção) ou exata + HNSW.
func montar(esc *escopo.Resultado, ped Pedido, par Parametros, vetor *pgvector.Vector) (string, *args, bool) {
	a := &args{}
	var categorias any // nil → NULL::text[]
	if len(ped.Categorias) > 0 {
		categorias = ped.Categorias
	}
	semantico := par.Modo != "textual"
	textual := par.Modo != "semantico"
	usaHNSW := false

	var ctes []string
	var vRef string
	if semantico {
		vRef = a.p(vetor) + "::vector"
		filtro := func(prefixo string, extra string) string {
			cols := a.p(esc.Colecoes)
			pares := a.p(esc.Pares)
			cat := a.p(categorias)
			return fmt.Sprintf(`%[1]scolecao = ANY(%[2]s::text[]) AND (%[1]scolecao || '/' || %[1]ssubcolecao) = ANY(%[3]s::text[])%[4]s
    AND (%[5]s::text[] IS NULL OR %[1]scategorias && %[5]s::text[])`, prefixo, cols, pares, extra, cat)
		}
		switch {
		case esc.Subcolecao == "":
			usaHNSW = true
			ctes = append(ctes, fmt.Sprintf(`cand AS MATERIALIZED (
  SELECT id, embedding <=> %[1]s AS dist FROM trecho
  WHERE %[2]s
  ORDER BY embedding <=> %[1]s
  LIMIT %[3]d
)`, vRef, filtro("", ""), candidatos))
		case !esc.Base:
			ctes = append(ctes, fmt.Sprintf(`cand AS MATERIALIZED (
  SELECT id, embedding <=> %[1]s AS dist FROM trecho
  WHERE %[2]s
  ORDER BY (embedding <=> %[1]s) + 0   -- "+ 0" de propósito: impede o HNSW, varredura exata na subcoleção
  LIMIT %[3]d
)`, vRef, filtro("", ""), candidatos))
		default:
			usaHNSW = true
			parSub := a.p(esc.ParSub) + "::text"
			ctes = append(ctes, fmt.Sprintf(`cand_sub AS MATERIALIZED (
  SELECT id, embedding <=> %[1]s AS dist FROM trecho
  WHERE %[2]s
  ORDER BY (embedding <=> %[1]s) + 0   -- exata
  LIMIT %[4]d
),
cand_base AS MATERIALIZED (
  SELECT id, embedding <=> %[1]s AS dist FROM trecho
  WHERE %[3]s
  ORDER BY embedding <=> %[1]s         -- HNSW
  LIMIT %[4]d
),
cand AS (   -- sem corte por distância: a base, mesmo mais próxima, não expulsa a subcoleção
  SELECT id, dist FROM cand_sub UNION ALL SELECT id, dist FROM cand_base
)`, vRef,
				filtro("", " AND (colecao || '/' || subcolecao) = "+parSub),
				filtro("", " AND (colecao || '/' || subcolecao) <> "+parSub), candidatos))
		}
		ctes = append(ctes, fmt.Sprintf(`sem AS (
  SELECT id, row_number() OVER (ORDER BY dist, id) AS rk FROM cand
  WHERE 1 - dist >= %s::float8
)`, a.p(par.SimilaridadeMinima)))
	}
	if textual {
		consulta := a.p(ped.Consulta) + "::text"
		if par.TextualOperador == "e" {
			ctes = append(ctes, fmt.Sprintf(`q AS (SELECT websearch_to_tsquery('gaiola_pt', %[1]s) || websearch_to_tsquery('gaiola_simples', %[1]s) AS tsq)`, consulta))
		} else {
			ctes = append(ctes, fmt.Sprintf(`q AS (SELECT gaiola_tsquery_ou('gaiola_pt', %[1]s) || gaiola_tsquery_ou('gaiola_simples', %[1]s) AS tsq)`, consulta))
		}
		ctes = append(ctes, fmt.Sprintf(`txt AS (
  SELECT t.id, row_number() OVER (ORDER BY ts_rank_cd(t.busca, q.tsq) DESC, t.id) AS rk
  FROM trecho t, q
  WHERE t.busca @@ q.tsq AND %s
  ORDER BY ts_rank_cd(t.busca, q.tsq) DESC, t.id
  LIMIT %d
)`, filtroT(a, esc, categorias), candidatos))
	}
	k := a.p(float64(kRRF)) + "::float8"
	switch par.Modo {
	case "hibrido":
		ctes = append(ctes, fmt.Sprintf(`fus AS (
  SELECT id, sem.rk AS rank_semantico, txt.rk AS rank_textual,
         coalesce(%s::float8 / (%s + sem.rk), 0) + coalesce(%s::float8 / (%s + txt.rk), 0) AS score
  FROM sem FULL OUTER JOIN txt USING (id)
)`, a.p(par.PesoSemantico), k, a.p(par.PesoTextual), k))
	case "semantico":
		ctes = append(ctes, fmt.Sprintf(`fus AS (
  SELECT id, rk AS rank_semantico, NULL::bigint AS rank_textual, %s::float8 / (%s + rk) AS score FROM sem
)`, a.p(par.PesoSemantico), k))
	default:
		ctes = append(ctes, fmt.Sprintf(`fus AS (
  SELECT id, NULL::bigint AS rank_semantico, rk AS rank_textual, %s::float8 / (%s + rk) AS score FROM txt
)`, a.p(par.PesoTextual), k))
	}
	simil := "NULL::float8"
	if semantico {
		simil = "1 - (t.embedding <=> " + vRef + ")"
	}
	var scoreMin any
	if par.ScoreMinimo != nil {
		scoreMin = *par.ScoreMinimo
	}
	sm := a.p(scoreMin)
	sql := "WITH " + strings.Join(ctes, ",\n") + fmt.Sprintf(`
SELECT f.id, f.rank_semantico, f.rank_textual, f.score, %s AS similaridade,
       t.colecao, t.subcolecao, t.secao, t.conteudo, t.categorias,
       d.id_externo, d.titulo, d.fonte_url
FROM fus f JOIN trecho t ON t.id = f.id JOIN documento d ON d.id = t.documento_id
WHERE %s::float8 IS NULL OR f.score >= %s::float8
ORDER BY f.score DESC, f.id
LIMIT %s`, simil, sm, sm, a.p(par.TopK))
	return sql, a, usaHNSW
}

func filtroT(a *args, esc *escopo.Resultado, categorias any) string {
	cols := a.p(esc.Colecoes)
	pares := a.p(esc.Pares)
	cat := a.p(categorias)
	return fmt.Sprintf(`t.colecao = ANY(%[1]s::text[]) AND (t.colecao || '/' || t.subcolecao) = ANY(%[2]s::text[])
    AND (%[3]s::text[] IS NULL OR t.categorias && %[3]s::text[])`, cols, pares, cat)
}

func (s *Servico) registrar(ctx context.Context, chamador string, esc *escopo.Resultado, ped Pedido, r *Resposta) (int64, error) {
	type item struct {
		ID            int64    `json:"id"`
		Similaridade  *float64 `json:"similaridade"`
		RankSemantico *int64   `json:"rank_semantico"`
		RankTextual   *int64   `json:"rank_textual"`
		Score         float64  `json:"score"`
	}
	itens := make([]item, len(r.Trechos))
	for i, t := range r.Trechos {
		itens[i] = item{t.ID, t.Similaridade, t.RankSemantico, t.RankTextual, t.Score}
	}
	res, _ := json.Marshal(itens)
	par, _ := json.Marshal(r.Parametros)
	var id int64
	err := s.Pool.QueryRow(ctx, `INSERT INTO consulta_log (chamador, escopo, subcolecao, consulta, modo, parametros, resultado, latencia_ms)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		chamador, esc.Colecoes, esc.Subcolecao, ped.Consulta, r.Parametros.Modo, par, res, r.LatenciaMs).Scan(&id)
	return id, err
}
