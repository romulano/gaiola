// Package embedding fala o formato OpenAI /v1/embeddings (Ollama hoje, arauto se um dia tiver a
// rota) e confere modelo e dimensão na subida (PLANO.md, seção 8).
package embedding

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const Lote = 64

var (
	ErrModeloAusente = errors.New("modelo não encontrado")
	ErrIndisponivel  = errors.New("serviço de embedding indisponível")
)

type Embedder interface {
	Embed(ctx context.Context, textos []string) ([][]float32, error)
	Modelo() string
}

type Cliente struct {
	URL    string
	modelo string
	HTTP   *http.Client
}

func NovoCliente(url, modelo string) *Cliente {
	return &Cliente{URL: url, modelo: modelo, HTTP: &http.Client{Timeout: 120 * time.Second}}
}

func (c *Cliente) Modelo() string { return c.modelo }

func (c *Cliente) Embed(ctx context.Context, textos []string) ([][]float32, error) {
	out := make([][]float32, 0, len(textos))
	for i := 0; i < len(textos); i += Lote {
		fim := min(i+Lote, len(textos))
		vs, err := c.lote(ctx, textos[i:fim])
		if err != nil {
			return nil, err
		}
		out = append(out, vs...)
	}
	return out, nil
}

func (c *Cliente) lote(ctx context.Context, textos []string) ([][]float32, error) {
	corpo, _ := json.Marshal(map[string]any{"model": c.modelo, "input": textos})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(corpo))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIndisponivel, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(b))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		if resp.StatusCode == http.StatusNotFound || strings.Contains(strings.ToLower(msg), "not found") {
			return nil, fmt.Errorf("%w: %s (%s)", ErrModeloAusente, c.modelo, msg)
		}
		if resp.StatusCode >= 500 {
			return nil, fmt.Errorf("%w: HTTP %d: %s", ErrIndisponivel, resp.StatusCode, msg)
		}
		return nil, fmt.Errorf("embedding: HTTP %d: %s", resp.StatusCode, msg)
	}
	var r struct {
		Data []struct {
			Index     int       `json:"index"`
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("embedding: resposta inválida: %w", err)
	}
	if len(r.Data) != len(textos) {
		return nil, fmt.Errorf("embedding: %d vetores para %d textos", len(r.Data), len(textos))
	}
	out := make([][]float32, len(textos))
	for _, d := range r.Data {
		if d.Index < 0 || d.Index >= len(textos) || out[d.Index] != nil {
			return nil, fmt.Errorf("embedding: índice %d inválido", d.Index)
		}
		out[d.Index] = d.Embedding
	}
	return out, nil
}

// Ping faz GET /api/version no host da URL de embedding (saúde: só confere que responde).
func (c *Cliente) Ping(ctx context.Context) error {
	u, err := url.Parse(c.URL)
	if err != nil {
		return err
	}
	u.Path, u.RawQuery = "/api/version", ""
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// ConferirSubida pede o embedding de um texto fixo e confere a dimensão. Ollama fora do ar:
// re-tenta com espera crescente até `espera`; modelo ausente ou dimensão errada: erro na hora.
func ConferirSubida(ctx context.Context, e Embedder, dim int, espera time.Duration, dormir func(time.Duration)) error {
	if dormir == nil {
		dormir = time.Sleep
	}
	var gasto time.Duration // pausas + tempo das chamadas (testável com dormir falso)
	pausa := time.Second
	for {
		t0 := time.Now()
		vs, err := e.Embed(ctx, []string{"gaiola: checagem de subida"})
		gasto += time.Since(t0)
		switch {
		case err == nil:
			if len(vs) != 1 || len(vs[0]) != dim {
				got := 0
				if len(vs) == 1 {
					got = len(vs[0])
				}
				return fmt.Errorf("dimensão do embedding %d, esperada %d (GAIOLA_EMBED_DIM e coluna vector)", got, dim)
			}
			return nil
		case errors.Is(err, ErrModeloAusente):
			return fmt.Errorf("modelo %s não encontrado no Ollama: rode make modelo", e.Modelo())
		case errors.Is(err, ErrIndisponivel):
			if gasto+pausa > espera {
				return fmt.Errorf("o serviço de embedding não respondeu em %s: %w", espera, err)
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			dormir(pausa)
			gasto += pausa
			pausa = min(pausa*2, 15*time.Second)
		default:
			return err
		}
	}
}
