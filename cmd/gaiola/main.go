// Comando gaiola: serviço de RAG com coleções por serviço (PLANO.md).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"gaiola/internal/acesso"
	"gaiola/internal/api"
	"gaiola/internal/banco"
	"gaiola/internal/busca"
	"gaiola/internal/colecao"
	"gaiola/internal/config"
	"gaiola/internal/embedding"
	"gaiola/internal/ingestao"
)

func uso() {
	fmt.Fprintln(os.Stderr, `uso: gaiola <comando>
  servir                         migra, confere o embedding e serve a API
  migrar                         só aplica as migrations
  saude [--url URL]              healthcheck (sai 0 se banco e embedding ok)
  colecao listar
  colecao criar <nome> [--descricao TEXTO] [--config JSON]
  reindexar --colecao NOME       recalcula os trechos a partir do texto guardado
  diagnostico [--url URL]        prova ponta a ponta com o modelo real (stack de pé)`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		uso()
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var err error
	switch os.Args[1] {
	case "servir":
		err = servir(ctx, log)
	case "migrar":
		err = comBanco(ctx, func(cfg *config.Config, pool *pgxpool.Pool) error {
			ap, err := banco.Migrar(ctx, pool)
			fmt.Println("aplicadas:", ap)
			return err
		})
	case "saude":
		err = saude(os.Args[2:])
	case "colecao":
		err = cmdColecao(ctx, os.Args[2:])
	case "reindexar":
		fs := flag.NewFlagSet("reindexar", flag.ExitOnError)
		col := fs.String("colecao", "", "coleção")
		fs.Parse(os.Args[2:])
		if *col == "" {
			uso()
		}
		err = comBanco(ctx, func(cfg *config.Config, pool *pgxpool.Pool) error {
			s := &ingestao.Servico{Pool: pool, Emb: embedding.NovoCliente(cfg.EmbedURL, cfg.EmbedModelo), Colecoes: colecao.Repo{Pool: pool}}
			n, err := s.Reindexar(ctx, *col)
			fmt.Printf("%d documento(s) reindexado(s)\n", n)
			return err
		})
	case "diagnostico":
		err = diagnostico(ctx, os.Args[2:])
	default:
		uso()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gaiola:", err)
		os.Exit(1)
	}
}

func comBanco(ctx context.Context, f func(*config.Config, *pgxpool.Pool) error) error {
	cfg, err := config.Ler()
	if err != nil {
		return err
	}
	pool, err := banco.Abrir(ctx, cfg.PostgresURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	return f(cfg, pool)
}

func servir(ctx context.Context, log *slog.Logger) error {
	cfg, err := config.Ler()
	if err != nil {
		return err
	}
	ac, desativados, err := acesso.Carregar(cfg.AcessoArq, cfg.Tokens)
	if err != nil {
		return err
	}
	if len(desativados) > 0 {
		log.Warn("chamadores sem token (desativados)", "chamadores", desativados)
	}
	pool, err := banco.Abrir(ctx, cfg.PostgresURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	aplicadas, err := banco.Migrar(ctx, pool)
	if err != nil {
		return err
	}
	if len(aplicadas) > 0 {
		log.Info("migrations aplicadas", "migrations", aplicadas)
	}
	dimCol, err := banco.DimensaoColuna(ctx, pool)
	if err != nil {
		return err
	}
	if dimCol != cfg.EmbedDim {
		return fmt.Errorf("GAIOLA_EMBED_DIM=%d, mas a coluna trecho.embedding é vector(%d)", cfg.EmbedDim, dimCol)
	}
	emb := embedding.NovoCliente(cfg.EmbedURL, cfg.EmbedModelo)
	if err := embedding.ConferirSubida(ctx, emb, cfg.EmbedDim, time.Duration(cfg.EsperaEmbed)*time.Second, nil); err != nil {
		return err
	}
	cols := colecao.Repo{Pool: pool}
	a := &api.API{
		Acesso: ac, Pool: pool, Colecoes: cols, EmbedPing: emb, Log: log,
		Ingestao: &ingestao.Servico{Pool: pool, Emb: emb, Colecoes: cols},
		Busca:    &busca.Servico{Pool: pool, Emb: emb, Colecoes: cols, Global: cfg.Busca},
	}
	srv := &http.Server{Addr: cfg.Escuta, Handler: a.Rotas(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 5 * time.Minute, WriteTimeout: 10 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	erros := make(chan error, 1)
	go func() { erros <- srv.ListenAndServe() }()
	log.Info("gaiola no ar", "escuta", cfg.Escuta, "chamadores", ac.Chamadores(), "modelo", cfg.EmbedModelo)
	select {
	case err := <-erros:
		return err
	case <-ctx.Done():
	}
	fim, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := srv.Shutdown(fim); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func saude(args []string) error {
	fs := flag.NewFlagSet("saude", flag.ExitOnError)
	url := fs.String("url", "http://127.0.0.1:8080/v1/saude", "URL da saúde")
	fs.Parse(args)
	c := &http.Client{Timeout: 5 * time.Second}
	resp, err := c.Get(*url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var corpo map[string]string
	json.NewDecoder(resp.Body).Decode(&corpo)
	fmt.Println(corpo)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("saúde HTTP %d", resp.StatusCode)
	}
	return nil
}

func cmdColecao(ctx context.Context, args []string) error {
	if len(args) < 1 {
		uso()
	}
	return comBanco(ctx, func(cfg *config.Config, pool *pgxpool.Pool) error {
		repo := colecao.Repo{Pool: pool}
		switch args[0] {
		case "listar":
			lista, err := repo.Listar(ctx)
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "COLEÇÃO\tDOCUMENTOS\tTRECHOS\tTOP_K\tSIM_MIN\tOPERADOR\tDESCRIÇÃO")
			for _, c := range lista {
				fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%.2f\t%s\t%s\n", c.Nome, c.Documentos, c.Trechos, c.Config.TopK,
					c.Config.SimilaridadeMinima, c.Config.TextualOperador, c.Descricao)
			}
			return tw.Flush()
		case "criar":
			if len(args) < 2 {
				uso()
			}
			fs := flag.NewFlagSet("criar", flag.ExitOnError)
			desc := fs.String("descricao", "", "descrição")
			cfgJSON := fs.String("config", "", "config parcial em JSON")
			fs.Parse(args[2:])
			c, err := colecao.Padrao().Mesclar(json.RawMessage(*cfgJSON))
			if err != nil {
				return err
			}
			if err := repo.Criar(ctx, args[1], *desc, c); err != nil {
				return err
			}
			fmt.Println("coleção criada:", args[1])
			return nil
		}
		uso()
		return nil
	})
}
