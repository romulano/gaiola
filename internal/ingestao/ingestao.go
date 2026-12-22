// Package ingestao grava e apaga documentos (PLANO.md, seção 5, "Gravar documento").
// O hash de título+texto só dispensa o embedding: subcoleção, categorias, fonte e metadados são
// sempre comparados e atualizados, em `documento` e nos trechos, na mesma transação.
package ingestao

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pgvector/pgvector-go"

	"gaiola/internal/chunking"
	"gaiola/internal/colecao"
	"gaiola/internal/embedding"
	"gaiola/internal/escopo"
)

var (
	reIDExterno  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,199}$`)
	reCategoria  = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{0,62}$`)
	ErrValidacao = errors.New("validação")
	ErrNaoAchado = errors.New("não encontrado")
)

func IDExternoValido(s string) bool { return reIDExterno.MatchString(s) }

type Documento struct {
	IDExterno  string          `json:"id_externo,omitempty"` // só no lote; no PUT vem da rota
	Titulo     string          `json:"titulo"`
	Texto      string          `json:"texto"`
	Subcolecao string          `json:"subcolecao"`
	Categorias []string        `json:"categorias"`
	FonteURL   *string         `json:"fonte_url"`
	Metadados  json.RawMessage `json:"metadados"`
	Estrategia string          `json:"estrategia,omitempty"` // opcional: sobrepõe a da coleção
}

type Resultado struct {
	IDExterno string `json:"id_externo"`
	Estado    string `json:"estado"` // criado | reindexado | metadados | inalterado
	Trechos   int    `json:"trechos"`
}

type Servico struct {
	Pool     *pgxpool.Pool
	Emb      embedding.Embedder
	Colecoes colecao.Repo
}

func erroValidacao(f string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrValidacao, fmt.Sprintf(f, a...))
}

func normalizar(d *Documento) error {
	d.Titulo = strings.TrimSpace(d.Titulo)
	if d.Titulo == "" || len(d.Titulo) > 1000 {
		return erroValidacao("titulo vazio ou com mais de 1000 bytes")
	}
	if strings.TrimSpace(d.Texto) == "" {
		return erroValidacao("texto vazio")
	}
	if d.Subcolecao != "" && !escopo.SubcolecaoValida(d.Subcolecao) {
		return erroValidacao("subcolecao fora do formato")
	}
	cats := map[string]bool{}
	for _, c := range d.Categorias {
		if !reCategoria.MatchString(c) {
			return erroValidacao("categoria inválida %q", c)
		}
		cats[c] = true
	}
	d.Categorias = d.Categorias[:0]
	for c := range cats {
		d.Categorias = append(d.Categorias, c)
	}
	sort.Strings(d.Categorias)
	if d.Categorias == nil {
		d.Categorias = []string{}
	}
	if len(d.Metadados) == 0 || string(d.Metadados) == "null" {
		d.Metadados = json.RawMessage("{}")
	}
	var m map[string]any
	if err := json.Unmarshal(d.Metadados, &m); err != nil {
		return erroValidacao("metadados deve ser um objeto JSON")
	}
	d.Metadados, _ = json.Marshal(m) // forma canônica, para comparar com o gravado
	return nil
}

func hashConteudo(titulo, texto string) string {
	h := sha256.Sum256([]byte(titulo + "\x00" + texto))
	return hex.EncodeToString(h[:])
}

type gravado struct {
	id         int64
	hash       string
	subcolecao string
	categorias []string
	fonte      *string
	metadados  []byte
}

// Gravar cria ou atualiza o documento (PUT idempotente).
func (s *Servico) Gravar(ctx context.Context, col, idExterno string, d Documento) (*Resultado, error) {
	if !reIDExterno.MatchString(idExterno) {
		return nil, erroValidacao("id_externo fora de ^[A-Za-z0-9][A-Za-z0-9._:@-]{0,199}$")
	}
	if err := normalizar(&d); err != nil {
		return nil, err
	}
	cfg, err := s.Colecoes.Obter(ctx, s.Pool, col)
	if err != nil {
		return nil, err
	}
	if d.Estrategia != "" {
		cfg.Estrategia = d.Estrategia
		if err := cfg.Config.Validar(); err != nil {
			return nil, erroValidacao("%v", err)
		}
	}
	hash := hashConteudo(d.Titulo, d.Texto)
	atual, err := s.ler(ctx, s.Pool, col, idExterno)
	if err != nil {
		return nil, err
	}
	if atual != nil && atual.hash == hash {
		return s.atualizarMetadados(ctx, col, idExterno, d, hash)
	}

	// Conteúdo novo: chunking e embedding antes de abrir a transação.
	trechos := chunking.Quebrar(d.Texto, cfg.Config)
	entradas := make([]string, len(trechos))
	for i, t := range trechos {
		entradas[i] = chunking.Cabecalho(col, d.Titulo, t.Secao) + "\n" + t.Conteudo
	}
	vetores, err := s.Emb.Embed(ctx, entradas)
	if err != nil {
		return nil, err
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var id int64
	err = tx.QueryRow(ctx, `INSERT INTO documento
		(colecao, subcolecao, id_externo, titulo, categorias, fonte_url, metadados, hash_conteudo, modelo_embedding, atualizado_em)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9, now())
		ON CONFLICT (colecao, id_externo) DO UPDATE SET subcolecao = EXCLUDED.subcolecao, titulo = EXCLUDED.titulo,
		  categorias = EXCLUDED.categorias, fonte_url = EXCLUDED.fonte_url, metadados = EXCLUDED.metadados,
		  hash_conteudo = EXCLUDED.hash_conteudo, modelo_embedding = EXCLUDED.modelo_embedding, atualizado_em = now()
		RETURNING id`,
		col, d.Subcolecao, idExterno, d.Titulo, d.Categorias, d.FonteURL, []byte(d.Metadados), hash, s.Emb.Modelo()).Scan(&id)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO documento_texto (documento_id, texto) VALUES ($1, $2)
		ON CONFLICT (documento_id) DO UPDATE SET texto = EXCLUDED.texto`, id, d.Texto); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM trecho WHERE documento_id = $1`, id); err != nil {
		return nil, err
	}
	linhas := make([][]any, len(trechos))
	for i, t := range trechos {
		linhas[i] = []any{id, col, d.Subcolecao, d.Categorias, t.Ordem, t.Secao, t.Conteudo, pgvector.NewVector(vetores[i])}
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"trecho"},
		[]string{"documento_id", "colecao", "subcolecao", "categorias", "ordem", "secao", "conteudo", "embedding"},
		pgx.CopyFromRows(linhas)); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	estado := "criado"
	if atual != nil {
		estado = "reindexado"
	}
	return &Resultado{IDExterno: idExterno, Estado: estado, Trechos: len(trechos)}, nil
}

func (s *Servico) ler(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, col, idExterno string) (*gravado, error) {
	g := &gravado{}
	err := q.QueryRow(ctx, `SELECT id, hash_conteudo, subcolecao, categorias, fonte_url, metadados
		FROM documento WHERE colecao = $1 AND id_externo = $2`, col, idExterno).
		Scan(&g.id, &g.hash, &g.subcolecao, &g.categorias, &g.fonte, &g.metadados)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return g, err
}

func iguaisJSON(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return bytes.Equal(a, b)
	}
	ax, _ := json.Marshal(x)
	by, _ := json.Marshal(y)
	return bytes.Equal(ax, by)
}

func iguaisPtr(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// atualizarMetadados: hash igual, então o embedder não é chamado.
func (s *Servico) atualizarMetadados(ctx context.Context, col, idExterno string, d Documento, hash string) (*Resultado, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	g := &gravado{}
	err = tx.QueryRow(ctx, `SELECT id, hash_conteudo, subcolecao, categorias, fonte_url, metadados
		FROM documento WHERE colecao = $1 AND id_externo = $2 FOR UPDATE`, col, idExterno).
		Scan(&g.id, &g.hash, &g.subcolecao, &g.categorias, &g.fonte, &g.metadados)
	if err != nil {
		return nil, err
	}
	if g.hash != hash { // mudou entre a leitura e a transação: refaz pelo caminho completo
		tx.Rollback(ctx)
		return s.Gravar(ctx, col, idExterno, d)
	}
	var n int
	tx.QueryRow(ctx, `SELECT count(*) FROM trecho WHERE documento_id = $1`, g.id).Scan(&n)
	mudouTrecho := g.subcolecao != d.Subcolecao || !slices.Equal(g.categorias, d.Categorias)
	mudouDoc := mudouTrecho || !iguaisPtr(g.fonte, d.FonteURL) || !iguaisJSON(g.metadados, d.Metadados)
	if !mudouDoc {
		return &Resultado{IDExterno: idExterno, Estado: "inalterado", Trechos: n}, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE documento SET subcolecao = $2, categorias = $3, fonte_url = $4, metadados = $5,
		atualizado_em = now() WHERE id = $1`, g.id, d.Subcolecao, d.Categorias, d.FonteURL, []byte(d.Metadados)); err != nil {
		return nil, err
	}
	if mudouTrecho {
		if _, err := tx.Exec(ctx, `UPDATE trecho SET subcolecao = $2, categorias = $3 WHERE documento_id = $1`,
			g.id, d.Subcolecao, d.Categorias); err != nil {
			return nil, err
		}
	}
	return &Resultado{IDExterno: idExterno, Estado: "metadados", Trechos: n}, tx.Commit(ctx)
}

func (s *Servico) ApagarDocumento(ctx context.Context, col, idExterno string) error {
	if !reIDExterno.MatchString(idExterno) {
		return erroValidacao("id_externo fora do formato")
	}
	tag, err := s.Pool.Exec(ctx, `DELETE FROM documento WHERE colecao = $1 AND id_externo = $2`, col, idExterno)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNaoAchado
	}
	return nil
}

func (s *Servico) ApagarSubcolecao(ctx context.Context, col, sub string) (int64, error) {
	if !escopo.SubcolecaoValida(sub) {
		return 0, erroValidacao("subcolecao fora do formato")
	}
	tag, err := s.Pool.Exec(ctx, `DELETE FROM documento WHERE colecao = $1 AND subcolecao = $2`, col, sub)
	return tag.RowsAffected(), err
}

// Listado é um documento sem o texto (a listagem serve para sincronizar, não para buscar).
type Listado struct {
	ID         int64           `json:"-"`
	IDExterno  string          `json:"id_externo"`
	Titulo     string          `json:"titulo"`
	Subcolecao string          `json:"subcolecao"`
	Categorias []string        `json:"categorias"`
	FonteURL   *string         `json:"fonte_url"`
	Metadados  json.RawMessage `json:"metadados"`
}

// Listar devolve até `limite` documentos com id interno > apos e o próximo cursor (0 = fim).
func (s *Servico) Listar(ctx context.Context, col string, apos int64, limite int) ([]Listado, int64, error) {
	if _, err := s.Colecoes.Obter(ctx, s.Pool, col); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT id, id_externo, titulo, subcolecao, categorias, fonte_url, metadados
		FROM documento WHERE colecao = $1 AND id > $2 ORDER BY id LIMIT $3`, col, apos, limite)
	if err != nil {
		return nil, 0, err
	}
	docs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Listado])
	if err != nil {
		return nil, 0, err
	}
	if len(docs) < limite {
		return docs, 0, nil
	}
	return docs, docs[len(docs)-1].ID, nil
}

type ResumoSub struct {
	Subcolecao string `json:"subcolecao"`
	Documentos int64  `json:"documentos"`
}

func (s *Servico) ListarSubcolecoes(ctx context.Context, col string) ([]ResumoSub, error) {
	rows, err := s.Pool.Query(ctx, `SELECT subcolecao, count(*) FROM documento
		WHERE colecao = $1 AND subcolecao <> '' GROUP BY subcolecao ORDER BY subcolecao`, col)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ResumoSub])
}

// Reindexar recalcula os trechos de uma coleção a partir de documento_texto (seção 9).
func (s *Servico) Reindexar(ctx context.Context, col string) (int, error) {
	rows, err := s.Pool.Query(ctx, `SELECT d.id_externo, d.titulo, t.texto, d.subcolecao, d.categorias, d.fonte_url, d.metadados
		FROM documento d JOIN documento_texto t ON t.documento_id = d.id WHERE d.colecao = $1 ORDER BY d.id`, col)
	if err != nil {
		return 0, err
	}
	type item struct {
		id  string
		doc Documento
	}
	var itens []item
	for rows.Next() {
		var it item
		var meta []byte
		if err := rows.Scan(&it.id, &it.doc.Titulo, &it.doc.Texto, &it.doc.Subcolecao, &it.doc.Categorias, &it.doc.FonteURL, &meta); err != nil {
			rows.Close()
			return 0, err
		}
		it.doc.Metadados = meta
		itens = append(itens, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for i, it := range itens {
		if _, err := s.Pool.Exec(ctx, `UPDATE documento SET hash_conteudo = '' WHERE colecao = $1 AND id_externo = $2`, col, it.id); err != nil {
			return i, err
		}
		if _, err := s.Gravar(ctx, col, it.id, it.doc); err != nil {
			return i, err
		}
	}
	return len(itens), nil
}
