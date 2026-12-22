// Package config lê e valida a configuração do ambiente (PLANO.md, seções 6, 8 e 12).
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Busca são os padrões globais, usados na visão geral e com mais de uma coleção não-comum.
type Busca struct {
	TopK               int
	PesoSemantico      float64
	PesoTextual        float64
	SimilaridadeMinima float64
	TextualOperador    string
	HNSWMaxTuplas      int
}

type Config struct {
	Escuta      string
	PostgresURL string
	EmbedURL    string
	EmbedModelo string
	EmbedDim    int
	AcessoArq   string
	Tokens      map[string]string // chamador → token (de GAIOLA_TOKEN_<CHAMADOR>)
	Busca       Busca
	EsperaEmbed int // segundos de re-tentativa na checagem de subida
}

func Ler() (*Config, error) {
	var erros []string
	str := func(k, padrao string) string {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
		return padrao
	}
	inteiro := func(k string, padrao, min int) int {
		v := str(k, strconv.Itoa(padrao))
		n, err := strconv.Atoi(v)
		if err != nil || n < min {
			erros = append(erros, fmt.Sprintf("%s=%q: inteiro >= %d", k, v, min))
		}
		return n
	}
	real := func(k string, padrao, min, max float64) float64 {
		v := str(k, strconv.FormatFloat(padrao, 'f', -1, 64))
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < min || f > max {
			erros = append(erros, fmt.Sprintf("%s=%q: número entre %v e %v", k, v, min, max))
		}
		return f
	}
	c := &Config{
		Escuta:      str("GAIOLA_ESCUTA", ":8080"),
		PostgresURL: str("GAIOLA_PG_URL", ""),
		EmbedURL:    str("GAIOLA_EMBED_URL", "http://ollama:11434/v1/embeddings"),
		EmbedModelo: str("GAIOLA_EMBED_MODELO", "bge-m3:567m"),
		EmbedDim:    inteiro("GAIOLA_EMBED_DIM", 1024, 1),
		AcessoArq:   str("GAIOLA_ACESSO", "/config/acesso.json"),
		EsperaEmbed: inteiro("GAIOLA_EMBED_ESPERA_SEG", 120, 0),
		Busca: Busca{
			TopK:               inteiro("GAIOLA_BUSCA_TOP_K", 6, 1),
			PesoSemantico:      real("GAIOLA_BUSCA_PESO_SEMANTICO", 1, 0, 100),
			PesoTextual:        real("GAIOLA_BUSCA_PESO_TEXTUAL", 1, 0, 100),
			SimilaridadeMinima: real("GAIOLA_BUSCA_SIMILARIDADE_MINIMA", 0.5, -1, 1),
			TextualOperador:    str("GAIOLA_BUSCA_TEXTUAL_OPERADOR", "ou"),
			HNSWMaxTuplas:      inteiro("GAIOLA_BUSCA_HNSW_MAX_TUPLAS", 20000, 1),
		},
		Tokens: map[string]string{},
	}
	if c.PostgresURL == "" {
		erros = append(erros, "GAIOLA_PG_URL vazio")
	}
	if c.Busca.TextualOperador != "ou" && c.Busca.TextualOperador != "e" {
		erros = append(erros, "GAIOLA_BUSCA_TEXTUAL_OPERADOR deve ser ou|e")
	}
	if c.Busca.TopK > 100 {
		erros = append(erros, "GAIOLA_BUSCA_TOP_K acima de 100")
	}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if nome, ok := strings.CutPrefix(k, "GAIOLA_TOKEN_"); ok && strings.TrimSpace(v) != "" {
			if len(v) < 32 {
				erros = append(erros, k+": token com menos de 32 caracteres")
			}
			c.Tokens[strings.ToLower(nome)] = v
		}
	}
	if len(erros) > 0 {
		return nil, fmt.Errorf("configuração inválida: %s", strings.Join(erros, "; "))
	}
	return c, nil
}
