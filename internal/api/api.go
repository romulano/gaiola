// Package api expõe a Gaiola por HTTP (PLANO.md, seção 5).
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"gaiola/internal/acesso"
	"gaiola/internal/busca"
	"gaiola/internal/colecao"
	"gaiola/internal/embedding"
	"gaiola/internal/escopo"
	"gaiola/internal/ingestao"
)

const (
	limiteCorpo = 16 << 20
	limiteLote  = 64 << 20
	maxLote     = 1000
)

type Pinger interface{ Ping(context.Context) error }

type API struct {
	Acesso    *acesso.Acesso
	Pool      *pgxpool.Pool
	Colecoes  colecao.Repo
	Ingestao  *ingestao.Servico
	Busca     *busca.Servico
	EmbedPing Pinger
	Log       *slog.Logger
}

type chavePerm struct{}

func (a *API) Rotas() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /v1/saude", a.saude)
	m.Handle("GET /v1/colecoes", a.auth(a.listarColecoes))
	m.Handle("POST /v1/colecoes", a.auth(a.criarColecao))
	m.Handle("PATCH /v1/colecoes/{c}", a.auth(a.atualizarColecao))
	m.Handle("PUT /v1/colecoes/{c}/documentos/{id}", a.auth(a.gravar))
	m.Handle("GET /v1/colecoes/{c}/documentos", a.auth(a.listarDocumentos))
	m.Handle("DELETE /v1/colecoes/{c}/documentos/{id}", a.auth(a.apagar))
	m.Handle("POST /v1/colecoes/{c}/documentos:lote", a.auth(a.lote))
	m.Handle("GET /v1/colecoes/{c}/subcolecoes", a.auth(a.listarSub))
	m.Handle("DELETE /v1/colecoes/{c}/subcolecoes/{s}", a.auth(a.apagarSub))
	m.Handle("POST /v1/buscar", a.auth(a.buscar))
	return m
}

func (a *API) auth(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		p := a.Acesso.Autenticar(strings.TrimSpace(tok))
		if !ok || p == nil {
			erro(w, http.StatusUnauthorized, "token ausente ou inválido")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), chavePerm{}, p)))
	})
}

func perm(r *http.Request) *acesso.Permissao {
	return r.Context().Value(chavePerm{}).(*acesso.Permissao)
}

func jsonOK(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func erro(w http.ResponseWriter, status int, msg string) {
	jsonOK(w, status, map[string]string{"erro": msg})
}

func ler(w http.ResponseWriter, r *http.Request, limite int64, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limite))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		erro(w, http.StatusBadRequest, "JSON inválido: "+err.Error())
		return false
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		erro(w, http.StatusBadRequest, "JSON com conteúdo depois do objeto")
		return false
	}
	return true
}

// falha traduz erros dos serviços em status HTTP; o resto vira 500 sem detalhe para o cliente.
func (a *API) falha(w http.ResponseWriter, r *http.Request, err error) {
	var ep *busca.ErroPedido
	var ee *escopo.Erro
	switch {
	case errors.As(err, &ep):
		erro(w, ep.Status, ep.Msg)
	case errors.As(err, &ee):
		erro(w, ee.Status, ee.Msg)
	case errors.Is(err, ingestao.ErrValidacao):
		erro(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, colecao.ErrInexistente), errors.Is(err, ingestao.ErrNaoAchado):
		erro(w, http.StatusNotFound, err.Error())
	case errors.Is(err, colecao.ErrJaExiste):
		erro(w, http.StatusConflict, err.Error())
	case errors.Is(err, embedding.ErrIndisponivel), errors.Is(err, embedding.ErrModeloAusente):
		a.Log.Error("embedding", "rota", r.URL.Path, "erro", err)
		erro(w, http.StatusServiceUnavailable, "serviço de embedding indisponível")
	default:
		a.Log.Error("erro interno", "rota", r.URL.Path, "erro", err)
		erro(w, http.StatusInternalServerError, "erro interno")
	}
}

func (a *API) saude(w http.ResponseWriter, r *http.Request) {
	estado := map[string]string{"banco": "ok", "embedding": "ok"}
	status := http.StatusOK
	if err := a.Pool.Ping(r.Context()); err != nil {
		estado["banco"], status = "indisponivel", http.StatusServiceUnavailable
	}
	if err := a.EmbedPing.Ping(r.Context()); err != nil {
		estado["embedding"], status = "indisponivel", http.StatusServiceUnavailable
	}
	jsonOK(w, status, estado)
}

func (a *API) exigeAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !perm(r).Admin {
		erro(w, http.StatusForbidden, "só o admin")
		return false
	}
	return true
}

// exigeEscrita valida o nome da coleção e a permissão de escrita.
func (a *API) exigeEscrita(w http.ResponseWriter, r *http.Request) (string, bool) {
	c := r.PathValue("c")
	if !acesso.ColecaoValida(c) {
		erro(w, http.StatusBadRequest, "nome de coleção inválido")
		return "", false
	}
	if !perm(r).PodeEscrever(c) {
		erro(w, http.StatusForbidden, "token sem escrita em "+c)
		return "", false
	}
	return c, true
}

func (a *API) listarColecoes(w http.ResponseWriter, r *http.Request) {
	lista, err := a.Colecoes.Listar(r.Context())
	if err != nil {
		a.falha(w, r, err)
		return
	}
	p := perm(r)
	out := []colecao.Resumo{}
	for _, c := range lista {
		if p.PodeLer(c.Nome) {
			out = append(out, c)
		}
	}
	jsonOK(w, http.StatusOK, out)
}

func (a *API) criarColecao(w http.ResponseWriter, r *http.Request) {
	if !a.exigeAdmin(w, r) {
		return
	}
	var c struct {
		Nome      string          `json:"nome"`
		Descricao string          `json:"descricao"`
		Config    json.RawMessage `json:"config"`
	}
	if !ler(w, r, limiteCorpo, &c) {
		return
	}
	if !acesso.ColecaoValida(c.Nome) {
		erro(w, http.StatusBadRequest, "nome de coleção fora de ^[a-z0-9][a-z0-9_-]{0,62}$")
		return
	}
	cfg, err := colecao.Padrao().Mesclar(c.Config)
	if err != nil {
		erro(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := a.Colecoes.Criar(r.Context(), c.Nome, c.Descricao, cfg); err != nil {
		a.falha(w, r, err)
		return
	}
	jsonOK(w, http.StatusCreated, map[string]any{"nome": c.Nome, "config": cfg})
}

func (a *API) atualizarColecao(w http.ResponseWriter, r *http.Request) {
	if !a.exigeAdmin(w, r) {
		return
	}
	var parcial json.RawMessage
	if !ler(w, r, limiteCorpo, &parcial) {
		return
	}
	cfg, err := a.Colecoes.Atualizar(r.Context(), r.PathValue("c"), parcial)
	if err != nil {
		if errors.Is(err, colecao.ErrInexistente) {
			a.falha(w, r, err)
		} else {
			erro(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	jsonOK(w, http.StatusOK, cfg)
}

func (a *API) gravar(w http.ResponseWriter, r *http.Request) {
	c, ok := a.exigeEscrita(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !ingestao.IDExternoValido(id) {
		erro(w, http.StatusBadRequest, "id_externo fora de ^[A-Za-z0-9][A-Za-z0-9._:@-]{0,199}$")
		return
	}
	var d ingestao.Documento
	if !ler(w, r, limiteCorpo, &d) {
		return
	}
	if d.IDExterno != "" && d.IDExterno != id {
		erro(w, http.StatusBadRequest, "id_externo do corpo difere do caminho")
		return
	}
	res, err := a.Ingestao.Gravar(r.Context(), c, id, d)
	if err != nil {
		a.falha(w, r, err)
		return
	}
	status := http.StatusOK
	if res.Estado == "criado" {
		status = http.StatusCreated
	}
	jsonOK(w, status, res)
}

// listarDocumentos pagina a coleção inteira, subcoleções incluídas, para o serviço dono
// reabrir a própria base. Exige ESCRITA: quem só lê (painel) não pode varrer as missões.
func (a *API) listarDocumentos(w http.ResponseWriter, r *http.Request) {
	c, ok := a.exigeEscrita(w, r)
	if !ok {
		return
	}
	var apos int64
	limite := 500
	var err error
	q := r.URL.Query()
	if v := q.Get("apos"); v != "" {
		if apos, err = strconv.ParseInt(v, 10, 64); err != nil || apos < 0 {
			erro(w, http.StatusBadRequest, "apos deve ser um inteiro >= 0")
			return
		}
	}
	if v := q.Get("limite"); v != "" {
		if limite, err = strconv.Atoi(v); err != nil || limite < 1 || limite > maxLote {
			erro(w, http.StatusBadRequest, fmt.Sprintf("limite fora de 1..%d", maxLote))
			return
		}
	}
	docs, proximo, err := a.Ingestao.Listar(r.Context(), c, apos, limite)
	if err != nil {
		a.falha(w, r, err)
		return
	}
	jsonOK(w, http.StatusOK, map[string]any{"documentos": docs, "proximo": proximo})
}

func (a *API) apagar(w http.ResponseWriter, r *http.Request) {
	c, ok := a.exigeEscrita(w, r)
	if !ok {
		return
	}
	if err := a.Ingestao.ApagarDocumento(r.Context(), c, r.PathValue("id")); err != nil {
		a.falha(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) lote(w http.ResponseWriter, r *http.Request) {
	c, ok := a.exigeEscrita(w, r)
	if !ok {
		return
	}
	var corpo struct {
		Documentos []ingestao.Documento `json:"documentos"`
	}
	if !ler(w, r, limiteLote, &corpo) {
		return
	}
	if len(corpo.Documentos) == 0 || len(corpo.Documentos) > maxLote {
		erro(w, http.StatusBadRequest, fmt.Sprintf("lote com 1 a %d documentos", maxLote))
		return
	}
	for i, d := range corpo.Documentos {
		if !ingestao.IDExternoValido(d.IDExterno) {
			erro(w, http.StatusBadRequest, fmt.Sprintf("documento %d: id_externo fora do formato", i))
			return
		}
	}
	type item struct {
		*ingestao.Resultado
		IDExterno string `json:"id_externo"`
		Erro      string `json:"erro,omitempty"`
	}
	out := make([]item, 0, len(corpo.Documentos))
	falhas := 0
	for _, d := range corpo.Documentos {
		res, err := a.Ingestao.Gravar(r.Context(), c, d.IDExterno, d)
		if err != nil {
			falhas++
			msg := "erro interno"
			if errors.Is(err, ingestao.ErrValidacao) {
				msg = err.Error()
			} else {
				a.Log.Error("lote", "colecao", c, "id", d.IDExterno, "erro", err)
			}
			out = append(out, item{IDExterno: d.IDExterno, Erro: msg})
			continue
		}
		out = append(out, item{Resultado: res, IDExterno: d.IDExterno})
	}
	status := http.StatusOK
	if falhas > 0 {
		status = http.StatusMultiStatus
	}
	jsonOK(w, status, map[string]any{"resultados": out, "falhas": falhas})
}

func (a *API) listarSub(w http.ResponseWriter, r *http.Request) {
	c := r.PathValue("c")
	if !acesso.ColecaoValida(c) {
		erro(w, http.StatusBadRequest, "nome de coleção inválido")
		return
	}
	if !perm(r).PodeLer(c) {
		erro(w, http.StatusForbidden, "token não lê "+c)
		return
	}
	lista, err := a.Ingestao.ListarSubcolecoes(r.Context(), c)
	if err != nil {
		a.falha(w, r, err)
		return
	}
	if lista == nil {
		lista = []ingestao.ResumoSub{}
	}
	jsonOK(w, http.StatusOK, lista)
}

func (a *API) apagarSub(w http.ResponseWriter, r *http.Request) {
	c, ok := a.exigeEscrita(w, r)
	if !ok {
		return
	}
	n, err := a.Ingestao.ApagarSubcolecao(r.Context(), c, r.PathValue("s"))
	if err != nil {
		a.falha(w, r, err)
		return
	}
	jsonOK(w, http.StatusOK, map[string]int64{"documentos_apagados": n})
}

func (a *API) buscar(w http.ResponseWriter, r *http.Request) {
	var p busca.Pedido
	if !ler(w, r, limiteCorpo, &p) {
		return
	}
	res, err := a.Busca.Buscar(r.Context(), perm(r), p)
	if err != nil {
		a.falha(w, r, err)
		return
	}
	jsonOK(w, http.StatusOK, res)
}
