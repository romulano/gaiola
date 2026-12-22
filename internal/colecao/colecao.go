// Package colecao guarda a configuração de cada coleção (PLANO.md, seção 6).
package colecao

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"gaiola/internal/acesso"
	"gaiola/internal/chunking"
)

var (
	ErrInexistente = errors.New("coleção inexistente")
	ErrJaExiste    = errors.New("coleção já existe")
)

type Config struct {
	chunking.Config
	TopK               int      `json:"top_k"`
	PesoSemantico      float64  `json:"peso_semantico"`
	PesoTextual        float64  `json:"peso_textual"`
	SimilaridadeMinima float64  `json:"similaridade_minima"`
	TextualOperador    string   `json:"textual_operador"`
	ScoreMinimo        *float64 `json:"score_minimo"`
}

func Padrao() Config {
	return Config{Config: chunking.Padrao(), TopK: 6, PesoSemantico: 1, PesoTextual: 1,
		SimilaridadeMinima: 0.5, TextualOperador: "ou"}
}

func (c Config) Validar() error {
	if err := c.Config.Validar(); err != nil {
		return err
	}
	switch {
	case c.TopK < 1 || c.TopK > 100:
		return fmt.Errorf("top_k %d fora de 1..100", c.TopK)
	case c.PesoSemantico < 0 || c.PesoTextual < 0 || c.PesoSemantico+c.PesoTextual == 0:
		return errors.New("pesos devem ser >= 0 e não ambos zero")
	case c.SimilaridadeMinima < -1 || c.SimilaridadeMinima > 1:
		return errors.New("similaridade_minima fora de -1..1")
	case c.TextualOperador != "ou" && c.TextualOperador != "e":
		return errors.New("textual_operador deve ser ou|e")
	}
	return nil
}

// Mesclar aplica um JSON parcial sobre a config (campos desconhecidos são erro).
func (c Config) Mesclar(parcial json.RawMessage) (Config, error) {
	if len(parcial) == 0 || string(parcial) == "null" {
		return c, c.Validar()
	}
	dec := json.NewDecoder(strings.NewReader(string(parcial)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("config inválida: %w", err)
	}
	return c, c.Validar()
}

type Repo struct{ Pool *pgxpool.Pool }

func (r Repo) Criar(ctx context.Context, nome, descricao string, cfg Config) error {
	if !acesso.ColecaoValida(nome) {
		return fmt.Errorf("nome de coleção inválido: %q", nome)
	}
	if err := cfg.Validar(); err != nil {
		return err
	}
	b, _ := json.Marshal(cfg)
	_, err := r.Pool.Exec(ctx, `INSERT INTO colecao (nome, descricao, config) VALUES ($1, $2, $3)`, nome, descricao, b)
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return ErrJaExiste
	}
	return err
}

func (r Repo) Obter(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, nome string) (Config, error) {
	var b []byte
	err := q.QueryRow(ctx, `SELECT config FROM colecao WHERE nome = $1`, nome).Scan(&b)
	if errors.Is(err, pgx.ErrNoRows) {
		return Config{}, ErrInexistente
	}
	if err != nil {
		return Config{}, err
	}
	return Padrao().Mesclar(b)
}

func (r Repo) Atualizar(ctx context.Context, nome string, parcial json.RawMessage) (Config, error) {
	tx, err := r.Pool.Begin(ctx)
	if err != nil {
		return Config{}, err
	}
	defer tx.Rollback(ctx)
	var b []byte
	err = tx.QueryRow(ctx, `SELECT config FROM colecao WHERE nome = $1 FOR UPDATE`, nome).Scan(&b)
	if errors.Is(err, pgx.ErrNoRows) {
		return Config{}, ErrInexistente
	}
	if err != nil {
		return Config{}, err
	}
	atual, err := Padrao().Mesclar(b)
	if err != nil {
		return Config{}, err
	}
	nova, err := atual.Mesclar(parcial)
	if err != nil {
		return Config{}, err
	}
	nb, _ := json.Marshal(nova)
	if _, err := tx.Exec(ctx, `UPDATE colecao SET config = $2 WHERE nome = $1`, nome, nb); err != nil {
		return Config{}, err
	}
	return nova, tx.Commit(ctx)
}

func (r Repo) Nomes(ctx context.Context) ([]string, error) {
	rows, err := r.Pool.Query(ctx, `SELECT nome FROM colecao ORDER BY nome`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

type Resumo struct {
	Nome       string `json:"nome"`
	Descricao  string `json:"descricao"`
	Documentos int64  `json:"documentos"`
	Trechos    int64  `json:"trechos"`
	Config     Config `json:"config"`
}

func (r Repo) Listar(ctx context.Context) ([]Resumo, error) {
	rows, err := r.Pool.Query(ctx, `SELECT c.nome, c.descricao, c.config,
		(SELECT count(*) FROM documento d WHERE d.colecao = c.nome),
		(SELECT count(*) FROM trecho t WHERE t.colecao = c.nome)
		FROM colecao c ORDER BY c.nome`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Resumo
	for rows.Next() {
		var s Resumo
		var b []byte
		if err := rows.Scan(&s.Nome, &s.Descricao, &b, &s.Documentos, &s.Trechos); err != nil {
			return nil, err
		}
		if s.Config, err = Padrao().Mesclar(b); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
