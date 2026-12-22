// Package chunking quebra documentos em trechos (PLANO.md, seção 6). Tokens são estimados por
// caracteres/4: aproximação declarada, o Go não carrega o tokenizer do bge-m3.
package chunking

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

type Config struct {
	Estrategia         string `json:"estrategia"`
	ChunkTokens        int    `json:"chunk_tokens"`
	ChunkSobreposicao  int    `json:"chunk_sobreposicao"`
	RegistroTetoTokens int    `json:"registro_teto_tokens"`
}

func Padrao() Config {
	return Config{Estrategia: "por_secao", ChunkTokens: 500, ChunkSobreposicao: 60, RegistroTetoTokens: 1000}
}

func (c Config) Validar() error {
	switch c.Estrategia {
	case "registro", "por_secao":
	default:
		return fmt.Errorf("estratégia %q (use registro ou por_secao)", c.Estrategia)
	}
	if c.ChunkTokens < 50 || c.ChunkTokens > 8000 {
		return fmt.Errorf("chunk_tokens %d fora de 50..8000", c.ChunkTokens)
	}
	if c.ChunkSobreposicao < 0 || c.ChunkSobreposicao >= c.ChunkTokens {
		return fmt.Errorf("chunk_sobreposicao %d deve ser >= 0 e menor que chunk_tokens", c.ChunkSobreposicao)
	}
	if c.RegistroTetoTokens < 1 || c.RegistroTetoTokens > 8000 {
		return fmt.Errorf("registro_teto_tokens %d fora de 1..8000", c.RegistroTetoTokens)
	}
	return nil
}

type Trecho struct {
	Ordem    int
	Secao    string
	Conteudo string
}

// Tokens estima tokens por caracteres/4, arredondando para cima.
func Tokens(s string) int { return (utf8.RuneCountInString(s) + 3) / 4 }

// Quebrar aplica a estratégia. `registro` acima do teto cai para `por_secao`.
func Quebrar(texto string, c Config) []Trecho {
	texto = strings.TrimSpace(strings.ReplaceAll(texto, "\r\n", "\n"))
	if texto == "" {
		return nil
	}
	if c.Estrategia == "registro" && Tokens(texto) <= c.RegistroTetoTokens {
		return []Trecho{{Ordem: 0, Conteudo: texto}}
	}
	var out []Trecho
	for _, s := range secoes(texto) {
		for _, parte := range dividir(s.corpo, c.ChunkTokens*4, c.ChunkSobreposicao*4) {
			out = append(out, Trecho{Ordem: len(out), Secao: s.titulo, Conteudo: parte})
		}
	}
	return out
}

// Cabecalho é o texto de contexto que vai para o embedding junto com o trecho.
func Cabecalho(colecao, titulo, secao string) string {
	h := "[" + colecao + "] " + titulo
	if secao != "" {
		h += " › " + secao
	}
	return h
}

type secao struct{ titulo, corpo string }

// secoes quebra nos títulos Markdown (# ...). Texto antes do primeiro título vira seção sem nome.
func secoes(t string) []secao {
	var out []secao
	atual := secao{}
	var corpo []string
	fecha := func() {
		c := strings.TrimSpace(strings.Join(corpo, "\n"))
		if c != "" {
			atual.corpo = c
			out = append(out, atual)
		}
		corpo = nil
	}
	dentroCodigo := false
	for _, l := range strings.Split(t, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			dentroCodigo = !dentroCodigo
		}
		if !dentroCodigo && strings.HasPrefix(l, "#") {
			if titulo := strings.TrimSpace(strings.TrimLeft(l, "#")); titulo != "" && strings.HasPrefix(strings.TrimLeft(l, "#"), " ") {
				fecha()
				atual = secao{titulo: titulo}
				continue
			}
		}
		corpo = append(corpo, l)
	}
	fecha()
	return out
}

// dividir junta parágrafos até `max` caracteres; parágrafo maior que isso é cortado em runas.
// Cada pedaço a partir do segundo começa com os últimos `sobre` caracteres do anterior.
func dividir(t string, max, sobre int) []string {
	if utf8.RuneCountInString(t) <= max {
		return []string{t}
	}
	var pecas []string
	for _, p := range strings.Split(t, "\n\n") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		r := []rune(p)
		for len(r) > max {
			pecas = append(pecas, string(r[:max]))
			r = r[max:]
		}
		if len(r) > 0 {
			pecas = append(pecas, string(r))
		}
	}
	var out []string
	var atual strings.Builder
	for _, p := range pecas {
		if atual.Len() > 0 && utf8.RuneCountInString(atual.String())+2+utf8.RuneCountInString(p) > max {
			out = append(out, atual.String())
			cauda := ultimos(atual.String(), sobre)
			atual.Reset()
			if cauda != "" {
				atual.WriteString(cauda)
				atual.WriteString("\n\n")
			}
		}
		if atual.Len() > 0 && !strings.HasSuffix(atual.String(), "\n\n") {
			atual.WriteString("\n\n")
		}
		atual.WriteString(p)
	}
	if atual.Len() > 0 {
		out = append(out, atual.String())
	}
	return out
}

func ultimos(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[len(r)-n:])
}
