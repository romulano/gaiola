// Package escopo aplica as regras de isolamento da seção 1.1 antes de qualquer acesso ao banco.
// O SQL nunca decide isolamento sozinho: recebe daqui os pares (coleção, subcoleção) permitidos.
package escopo

import (
	"net/http"
	"regexp"
	"sort"

	"gaiola/internal/acesso"
)

var reSubcolecao = regexp.MustCompile(`^[a-z0-9][a-zA-Z0-9._:@-]{0,127}$`)

// SubcolecaoValida diz se o nome segue ^[a-z0-9][a-zA-Z0-9._:@-]{0,127}$.
func SubcolecaoValida(s string) bool { return reSubcolecao.MatchString(s) }

type Pedido struct {
	Colecoes     []string
	Subcolecao   string
	IncluirBase  bool
	Geral        bool
	IncluirComum *bool // nil = padrão (true)
}

type Resultado struct {
	Colecoes   []string // coleções que podem aparecer (segunda trava no SQL)
	Pares      []string // "colecao/subcolecao"; a base é "colecao/"
	Principal  string   // coleção cuja config vale; "" = padrões globais
	Subcolecao string   // "" sem subcoleção
	ParSub     string   // "colecao/subcolecao" quando há subcoleção
	Base       bool     // com subcoleção: incluir_base
}

type Erro struct {
	Status int
	Msg    string
}

func (e *Erro) Error() string { return e.Msg }

func e400(m string) *Erro { return &Erro{http.StatusBadRequest, m} }
func e403(m string) *Erro { return &Erro{http.StatusForbidden, m} }
func e404(m string) *Erro { return &Erro{http.StatusNotFound, m} }

// Resolver monta o escopo. `existentes` são as coleções cadastradas.
func Resolver(p *acesso.Permissao, ped Pedido, existentes []string) (*Resultado, error) {
	existe := map[string]bool{}
	for _, c := range existentes {
		existe[c] = true
	}
	incluirComum := ped.IncluirComum == nil || *ped.IncluirComum
	comumLegivel := p.PodeLer(acesso.Comum) && existe[acesso.Comum]

	for _, c := range ped.Colecoes {
		if !acesso.ColecaoValida(c) {
			return nil, e400("coleção com nome inválido: " + c)
		}
	}
	if ped.IncluirBase && ped.Subcolecao == "" {
		return nil, e400("incluir_base só tem sentido com subcolecao")
	}
	if ped.Geral && ped.Subcolecao != "" {
		return nil, e400("geral e subcolecao não combinam: a visão geral nunca inclui subcoleções")
	}
	if ped.Subcolecao != "" && !SubcolecaoValida(ped.Subcolecao) {
		return nil, e400("subcolecao fora do formato")
	}

	if ped.Geral {
		if !p.Geral {
			return nil, e403("token sem permissão para a visão geral")
		}
		r := &Resultado{}
		for c := range existe {
			if p.PodeLer(c) {
				r.Colecoes = append(r.Colecoes, c)
			}
		}
		sort.Strings(r.Colecoes)
		for _, c := range r.Colecoes {
			r.Pares = append(r.Pares, c+"/")
		}
		return r, nil
	}

	if ped.Subcolecao != "" {
		var alvos []string
		for _, c := range ped.Colecoes {
			if c != acesso.Comum {
				alvos = append(alvos, c)
			}
		}
		if len(ped.Colecoes) == 0 {
			alvos = p.Proprias()
		}
		alvos = unicos(alvos)
		if len(alvos) != 1 {
			return nil, e400("subcolecao exige exatamente uma coleção-alvo (não-comum)")
		}
		alvo := alvos[0]
		if !p.PodeLer(alvo) {
			return nil, e403("coleção-alvo fora do que o token lê: " + alvo)
		}
		if !existe[alvo] {
			return nil, e404("coleção inexistente: " + alvo)
		}
		r := &Resultado{Principal: alvo, Subcolecao: ped.Subcolecao, ParSub: alvo + "/" + ped.Subcolecao, Base: ped.IncluirBase}
		r.Colecoes = []string{alvo}
		r.Pares = []string{r.ParSub}
		if ped.IncluirBase {
			r.Pares = append(r.Pares, alvo+"/")
			if incluirComum && comumLegivel {
				r.Colecoes = append(r.Colecoes, acesso.Comum)
				r.Pares = append(r.Pares, acesso.Comum+"/")
			}
		}
		return r, nil
	}

	var cols []string
	if len(ped.Colecoes) == 0 {
		if p.LeTudo() {
			return nil, e400("informe colecoes ou geral: true (a visão geral só vale quando pedida)")
		}
		for _, c := range p.Le {
			if existe[c] {
				cols = append(cols, c)
			}
		}
		if !incluirComum {
			cols = sem(cols, acesso.Comum)
		}
	} else {
		for _, c := range ped.Colecoes {
			if !p.PodeLer(c) {
				return nil, e403("coleção fora do que o token lê: " + c)
			}
			if !existe[c] {
				return nil, e404("coleção inexistente: " + c)
			}
			cols = append(cols, c)
		}
	}
	if incluirComum && comumLegivel {
		cols = append(cols, acesso.Comum)
	}
	cols = unicos(cols)
	if len(cols) == 0 {
		return nil, e400("nenhuma coleção legível no escopo")
	}
	r := &Resultado{Colecoes: cols}
	var naoComum []string
	for _, c := range cols {
		r.Pares = append(r.Pares, c+"/")
		if c != acesso.Comum {
			naoComum = append(naoComum, c)
		}
	}
	switch {
	case len(naoComum) == 1:
		r.Principal = naoComum[0]
	case len(naoComum) == 0:
		r.Principal = acesso.Comum
	}
	return r, nil
}

func unicos(l []string) []string {
	m := map[string]bool{}
	var r []string
	for _, x := range l {
		if !m[x] {
			m[x] = true
			r = append(r, x)
		}
	}
	sort.Strings(r)
	return r
}

func sem(l []string, x string) []string {
	var r []string
	for _, y := range l {
		if y != x {
			r = append(r, y)
		}
	}
	return r
}
