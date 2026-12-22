// Package banco abre o pool do Postgres e aplica as migrations embutidas (PLANO.md, seção 3).
package banco

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	pgxvec "github.com/pgvector/pgvector-go/pgx"
)

//go:embed migrations/*.sql
var migracoes embed.FS

// Abrir cria o pool, registra o tipo vector em cada conexão e espera o banco responder.
func Abrir(ctx context.Context, url string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("GAIOLA_PG_URL inválida: %w", err)
	}
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		// a extensão pode ainda não existir na primeira conexão (antes da migration)
		var existe bool
		if err := c.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'vector')`).Scan(&existe); err != nil {
			return err
		}
		if existe {
			return pgxvec.RegisterTypes(ctx, c)
		}
		return nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	limite := time.Now().Add(60 * time.Second)
	for {
		err = pool.Ping(ctx)
		if err == nil || time.Now().After(limite) {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres não respondeu: %w", err)
	}
	return pool, nil
}

// Migrar aplica, em ordem e sob advisory lock, as migrations ainda não aplicadas.
func Migrar(ctx context.Context, pool *pgxpool.Pool) ([]string, error) {
	nomes, err := fs.Glob(migracoes, "migrations/*.sql")
	if err != nil {
		return nil, err
	}
	sort.Strings(nomes)
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(727272)`); err != nil {
		return nil, err
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock(727272)`)
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migracoes (
		nome text PRIMARY KEY, aplicada_em timestamptz NOT NULL DEFAULT now())`); err != nil {
		return nil, err
	}
	var aplicadas []string
	for _, n := range nomes {
		base := strings.TrimPrefix(n, "migrations/")
		var ja bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migracoes WHERE nome = $1)`, base).Scan(&ja); err != nil {
			return nil, err
		}
		if ja {
			continue
		}
		sqlb, err := migracoes.ReadFile(n)
		if err != nil {
			return nil, err
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, string(sqlb)); err != nil {
			tx.Rollback(ctx)
			return nil, fmt.Errorf("migration %s: %w", base, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migracoes (nome) VALUES ($1)`, base); err != nil {
			tx.Rollback(ctx)
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		aplicadas = append(aplicadas, base)
	}
	// conexões abertas antes da extensão existir não conhecem o tipo vector
	pool.Reset()
	return aplicadas, nil
}

// DimensaoColuna devolve N de trecho.embedding vector(N).
func DimensaoColuna(ctx context.Context, pool *pgxpool.Pool) (int, error) {
	var n int
	err := pool.QueryRow(ctx, `SELECT atttypmod FROM pg_attribute
		WHERE attrelid = 'trecho'::regclass AND attname = 'embedding'`).Scan(&n)
	return n, err
}
