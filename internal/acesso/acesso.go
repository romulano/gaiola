// Package acesso mapeia tokens para permissões (PLANO.md, seção 5).
package acesso

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

const Comum = "comum"

var reColecao = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// ColecaoValida diz se o nome segue ^[a-z0-9][a-z0-9_-]{0,62}$ (sem '/').
func ColecaoValida(s string) bool { return reColecao.MatchString(s) }

type Permissao struct {
	Nome    string   `json:"-"`
	Le      []string `json:"le"`
	Escreve []string `json:"escreve"`
	Geral   bool     `json:"geral,omitempty"`
	Admin   bool     `json:"admin,omitempty"`
}

func contem(lista []string, c string) bool {
	for _, x := range lista {
		if x == "*" || x == c {
			return true
		}
	}
	return false
}

func (p *Permissao) PodeLer(c string) bool      { return contem(p.Le, c) }
func (p *Permissao) PodeEscrever(c string) bool { return contem(p.Escreve, c) }
func (p *Permissao) LeTudo() bool {
	for _, x := range p.Le {
		if x == "*" {
			return true
		}
	}
	return false
}

// Proprias são as coleções graváveis e não-comum, sem curinga.
func (p *Permissao) Proprias() []string {
	var r []string
	for _, c := range p.Escreve {
		if c != "*" && c != Comum {
			r = append(r, c)
		}
	}
	return r
}

type Arquivo struct {
	Chamadores map[string]*Permissao `json:"chamadores"`
}

type Acesso struct {
	porHash map[[32]byte]*Permissao
	nomes   []string
}

// Carregar lê o acesso.json (campo desconhecido é erro) e liga cada chamador ao seu token.
// Chamador sem token fica desativado e é avisado em `desativados`.
func Carregar(caminho string, tokens map[string]string) (*Acesso, []string, error) {
	b, err := os.ReadFile(caminho)
	if err != nil {
		return nil, nil, err
	}
	return carregar(b, tokens)
}

func carregar(b []byte, tokens map[string]string) (*Acesso, []string, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var arq Arquivo
	if err := dec.Decode(&arq); err != nil {
		return nil, nil, fmt.Errorf("acesso.json: %w", err)
	}
	if len(arq.Chamadores) == 0 {
		return nil, nil, fmt.Errorf("acesso.json sem chamadores")
	}
	a := &Acesso{porHash: map[[32]byte]*Permissao{}}
	var desativados []string
	vistos := map[string]string{}
	for nome, p := range arq.Chamadores {
		if p == nil || !reColecao.MatchString(nome) {
			return nil, nil, fmt.Errorf("acesso.json: chamador %q inválido", nome)
		}
		for _, c := range append(append([]string{}, p.Le...), p.Escreve...) {
			if c != "*" && !reColecao.MatchString(c) {
				return nil, nil, fmt.Errorf("acesso.json: %s cita coleção inválida %q", nome, c)
			}
		}
		p.Nome = nome
		tok := tokens[strings.ToLower(nome)]
		if tok == "" {
			desativados = append(desativados, nome)
			continue
		}
		if outro, dup := vistos[tok]; dup {
			return nil, nil, fmt.Errorf("acesso.json: %s e %s com o mesmo token", outro, nome)
		}
		vistos[tok] = nome
		a.porHash[sha256.Sum256([]byte(tok))] = p
		a.nomes = append(a.nomes, nome)
	}
	sort.Strings(a.nomes)
	sort.Strings(desativados)
	return a, desativados, nil
}

// Autenticar devolve a permissão do token, ou nil. A comparação é pelo hash, em tempo constante.
func (a *Acesso) Autenticar(token string) *Permissao {
	if token == "" {
		return nil
	}
	h := sha256.Sum256([]byte(token))
	var achado *Permissao
	for k, p := range a.porHash {
		if subtle.ConstantTimeCompare(k[:], h[:]) == 1 {
			achado = p
		}
	}
	return achado
}

func (a *Acesso) Chamadores() []string { return a.nomes }
