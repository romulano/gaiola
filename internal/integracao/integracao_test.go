//go:build integracao

// Testes de integração (PLANO.md, seção 12): Postgres/pgvector real, embedder falso, API de verdade
// por httptest. Rodam com `make teste-integracao`, sem internet, sem Ollama e sem modelo.
package integracao

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pgvector/pgvector-go"

	"gaiola/internal/acesso"
	"gaiola/internal/api"
	"gaiola/internal/banco"
	"gaiola/internal/busca"
	"gaiola/internal/colecao"
	"gaiola/internal/config"
	"gaiola/internal/embedding"
	"gaiola/internal/ingestao"
)

const dim = 1024

var pool *pgxpool.Pool

func TestMain(m *testing.M) {
	url := os.Getenv("GAIOLA_TESTE_PG")
	if url == "" {
		fmt.Fprintln(os.Stderr, "GAIOLA_TESTE_PG ausente: rode make teste-integracao")
		os.Exit(1)
	}
	ctx := context.Background()
	var err error
	if pool, err = banco.Abrir(ctx, url); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if _, err = banco.Migrar(ctx, pool); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

var tokens = map[string]string{
	"cangaceiro": "tok-cangaceiro-0123456789abcdef0123456789",
	"batedor":    "tok-batedor-0123456789abcdef0123456789abc",
	"painel":     "tok-painel-0123456789abcdef0123456789abcd",
	"admin":      "tok-admin-0123456789abcdef0123456789abcde",
	"semcomum":   "tok-semcomum-0123456789abcdef0123456789a",
}

type ambiente struct {
	t   *testing.T
	srv *httptest.Server
	emb *embedding.Falso
	bus *busca.Servico
}

// novo zera o banco, cria as coleções e sobe a API. `cfgs` sobrepõe a config de coleções.
func novo(t *testing.T, cfgs map[string]string) *ambiente {
	t.Helper()
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `TRUNCATE consulta_log, trecho, documento_texto, documento, colecao RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	repo := colecao.Repo{Pool: pool}
	for _, c := range []string{"cangaceiro", "batedor", "comum"} {
		cfg, err := colecao.Padrao().Mesclar(json.RawMessage(cfgs[c]))
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.Criar(ctx, c, "", cfg); err != nil {
			t.Fatal(err)
		}
	}
	arq := filepath.Join(t.TempDir(), "acesso.json")
	os.WriteFile(arq, []byte(`{"chamadores":{
	  "cangaceiro":{"le":["cangaceiro","comum"],"escreve":["cangaceiro"]},
	  "batedor":{"le":["batedor","comum"],"escreve":["batedor"]},
	  "semcomum":{"le":["cangaceiro"],"escreve":[]},
	  "painel":{"le":["*"],"escreve":[],"geral":true},
	  "admin":{"le":["*"],"escreve":["*"],"geral":true,"admin":true}}}`), 0o600)
	ac, _, err := acesso.Carregar(arq, tokens)
	if err != nil {
		t.Fatal(err)
	}
	emb := embedding.NovoFalso(dim)
	global := config.Busca{TopK: 6, PesoSemantico: 1, PesoTextual: 1, SimilaridadeMinima: 0.5, TextualOperador: "ou", HNSWMaxTuplas: 20000}
	bus := &busca.Servico{Pool: pool, Emb: emb, Colecoes: repo, Global: global}
	a := &api.API{Acesso: ac, Pool: pool, Colecoes: repo, EmbedPing: pingOK{}, Log: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		Ingestao: &ingestao.Servico{Pool: pool, Emb: emb, Colecoes: repo}, Busca: bus}
	srv := httptest.NewServer(a.Rotas())
	t.Cleanup(srv.Close)
	return &ambiente{t: t, srv: srv, emb: emb, bus: bus}
}

type pingOK struct{}

func (pingOK) Ping(context.Context) error { return nil }

func (e *ambiente) req(quem, metodo, caminho string, corpo any) (int, map[string]any) {
	e.t.Helper()
	var b *bytes.Reader
	if corpo == nil {
		b = bytes.NewReader(nil)
	} else {
		j, _ := json.Marshal(corpo)
		b = bytes.NewReader(j)
	}
	r, _ := http.NewRequest(metodo, e.srv.URL+caminho, b)
	if quem != "" {
		r.Header.Set("Authorization", "Bearer "+tokens[quem])
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	var bruto json.RawMessage
	json.NewDecoder(resp.Body).Decode(&bruto)
	if json.Unmarshal(bruto, &out) != nil {
		out = map[string]any{"_lista": json.RawMessage(bruto)}
	}
	return resp.StatusCode, out
}

func (e *ambiente) put(quem, col, id string, doc map[string]any) {
	e.t.Helper()
	st, out := e.req(quem, "PUT", "/v1/colecoes/"+col+"/documentos/"+id, doc)
	if st != 200 && st != 201 {
		e.t.Fatalf("PUT %s/%s: %d %v", col, id, st, out)
	}
}

// buscar devolve status, ids externos na ordem e a resposta.
func (e *ambiente) buscar(quem string, ped map[string]any) (int, []string, map[string]any) {
	e.t.Helper()
	st, out := e.req(quem, "POST", "/v1/buscar", ped)
	var ids []string
	lista, _ := out["trechos"].([]any)
	for _, t := range lista {
		m := t.(map[string]any)
		ids = append(ids, m["documento"].(map[string]any)["id_externo"].(string))
	}
	return st, ids, out
}

func ordenados(l []string) []string {
	c := slices.Clone(l)
	sort.Strings(c)
	return slices.Compact(c)
}

func igual(t *testing.T, nome string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(ordenados(got), ordenados(want)) {
		t.Errorf("%s: veio %v, esperado %v", nome, got, want)
	}
}

// ---------- isolamento de subcoleção (seção 1.1) ----------

func montarMissoes(e *ambiente) {
	e.put("cangaceiro", "cangaceiro", "base1", map[string]any{"titulo": "Jenkins", "texto": "jenkins exposto na base"})
	e.put("cangaceiro", "cangaceiro", "fato41", map[string]any{"titulo": "Jenkins", "texto": "jenkins exposto na T-41", "subcolecao": "missao:T-41"})
	e.put("cangaceiro", "cangaceiro", "fato42", map[string]any{"titulo": "Jenkins", "texto": "jenkins exposto na T-42", "subcolecao": "missao:T-42"})
	e.put("admin", "comum", "com1", map[string]any{"titulo": "Jenkins", "texto": "jenkins exposto, guia comum"})
	e.put("batedor", "batedor", "bat1", map[string]any{"titulo": "Jenkins", "texto": "jenkins exposto no batedor"})
}

func TestIsolamentoSubcolecao(t *testing.T) {
	e := novo(t, map[string]string{"cangaceiro": `{"similaridade_minima":-1}`})
	montarMissoes(e)
	q := func(extra map[string]any) map[string]any {
		m := map[string]any{"consulta": "jenkins", "modo": "textual"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	_, ids, _ := e.buscar("cangaceiro", q(nil))
	igual(t, "sem subcoleção não vê subcoleção", ids, "base1", "com1")
	_, ids, _ = e.buscar("cangaceiro", q(map[string]any{"subcolecao": "missao:T-41"}))
	igual(t, "T-41 não vê T-42", ids, "fato41")
	_, ids, _ = e.buscar("cangaceiro", q(map[string]any{"subcolecao": "missao:T-42", "incluir_comum": true}))
	igual(t, "subcoleção sem incluir_base", ids, "fato42")
	_, ids, _ = e.buscar("cangaceiro", q(map[string]any{"subcolecao": "missao:T-42", "incluir_base": true, "incluir_comum": true}))
	igual(t, "incluir_base + comum", ids, "fato42", "base1", "com1")
	_, ids, _ = e.buscar("cangaceiro", q(map[string]any{"subcolecao": "missao:T-42", "incluir_base": true, "incluir_comum": false}))
	igual(t, "incluir_base sem comum", ids, "fato42", "base1")
	_, ids, _ = e.buscar("admin", q(map[string]any{"colecoes": []string{"cangaceiro"}, "subcolecao": "missao:T-42", "incluir_base": true}))
	igual(t, "outra coleção nunca entra", ids, "fato42", "base1", "com1")

	// coleção-alvo
	st, ids, _ := e.buscar("cangaceiro", q(map[string]any{"colecoes": []string{"cangaceiro", "comum"}, "subcolecao": "missao:T-41"}))
	if st != 200 {
		t.Errorf("[cangaceiro, comum] + subcoleção: %d", st)
	}
	igual(t, "[cangaceiro, comum] resolve cangaceiro", ids, "fato41")
	st, _, _ = e.buscar("admin", q(map[string]any{"colecoes": []string{"cangaceiro", "batedor"}, "subcolecao": "missao:T-41"}))
	if st != 400 {
		t.Errorf("duas coleções-alvo: %d", st)
	}
	st, _, _ = e.buscar("painel", q(map[string]any{"subcolecao": "missao:T-41"}))
	if st != 400 {
		t.Errorf("painel sem coleção própria: %d", st)
	}
	st, _, _ = e.buscar("painel", q(nil))
	if st != 400 {
		t.Errorf("painel sem colecoes nem geral: %d", st)
	}
	st, ids, _ = e.buscar("semcomum", q(map[string]any{"incluir_comum": true}))
	if st != 200 {
		t.Errorf("incluir_comum sem ler comum: %d", st)
	}
	igual(t, "token que não lê comum", ids, "base1")
	st, _, _ = e.buscar("painel", q(map[string]any{"geral": true, "subcolecao": "missao:T-41"}))
	if st != 400 {
		t.Errorf("geral + subcolecao: %d", st)
	}
	_, ids, _ = e.buscar("painel", q(map[string]any{"geral": true}))
	igual(t, "visão geral não vê subcoleção", ids, "base1", "com1", "bat1")
	st, _, _ = e.buscar("cangaceiro", q(map[string]any{"incluir_base": true}))
	if st != 400 {
		t.Errorf("incluir_base sem subcolecao: %d", st)
	}

	// os mesmos recortes no modo híbrido (caminho HNSW / exato)
	for _, modo := range []string{"hibrido", "semantico"} {
		_, ids, _ = e.buscar("cangaceiro", q(map[string]any{"modo": modo, "subcolecao": "missao:T-41"}))
		igual(t, modo+" em T-41", ids, "fato41")
		_, ids, _ = e.buscar("cangaceiro", q(map[string]any{"modo": modo}))
		igual(t, modo+" sem subcoleção", ids, "base1", "com1")
		for _, id := range ids {
			if strings.HasPrefix(id, "fato") {
				t.Errorf("%s sem subcoleção trouxe %s", modo, id)
			}
		}
	}

	st, out := e.req("cangaceiro", "DELETE", "/v1/colecoes/cangaceiro/subcolecoes/missao:T-41", nil)
	if st != 200 || out["documentos_apagados"] != float64(1) {
		t.Fatalf("apagar T-41: %d %v", st, out)
	}
	_, ids, _ = e.buscar("cangaceiro", q(map[string]any{"subcolecao": "missao:T-42"}))
	igual(t, "T-42 intacta", ids, "fato42")
	_, ids, _ = e.buscar("cangaceiro", q(map[string]any{"subcolecao": "missao:T-41"}))
	igual(t, "T-41 apagada", ids)
}

// ---------- acesso ----------

func TestAcesso(t *testing.T) {
	e := novo(t, nil)
	doc := map[string]any{"titulo": "x", "texto": "y"}
	casos := []struct {
		nome, quem, metodo, caminho string
		corpo                       any
		want                        int
	}{
		{"sem token", "", "POST", "/v1/buscar", map[string]any{"consulta": "x"}, 401},
		{"escrita sem permissão", "cangaceiro", "PUT", "/v1/colecoes/batedor/documentos/a", doc, 403},
		{"painel não escreve", "painel", "PUT", "/v1/colecoes/cangaceiro/documentos/a", doc, 403},
		{"geral sem permissão", "cangaceiro", "POST", "/v1/buscar", map[string]any{"consulta": "x", "geral": true}, 403},
		{"coleção fora do token", "cangaceiro", "POST", "/v1/buscar", map[string]any{"consulta": "x", "colecoes": []string{"batedor"}}, 403},
		{"coleção com /", "admin", "POST", "/v1/buscar", map[string]any{"consulta": "x", "colecoes": []string{"a/b"}}, 400},
		{"coleção fora do formato no caminho", "admin", "PUT", "/v1/colecoes/Maiuscula/documentos/a", doc, 400},
		{"id_externo com %2F", "cangaceiro", "PUT", "/v1/colecoes/cangaceiro/documentos/a%2Fb", doc, 400},
		{"lote com /", "cangaceiro", "POST", "/v1/colecoes/cangaceiro/documentos:lote", map[string]any{"documentos": []any{map[string]any{"id_externo": "a/b", "titulo": "x", "texto": "y"}}}, 400},
		{"lote com .", "cangaceiro", "POST", "/v1/colecoes/cangaceiro/documentos:lote", map[string]any{"documentos": []any{map[string]any{"id_externo": ".", "titulo": "x", "texto": "y"}}}, 400},
		{"lote com ..", "cangaceiro", "POST", "/v1/colecoes/cangaceiro/documentos:lote", map[string]any{"documentos": []any{map[string]any{"id_externo": "..", "titulo": "x", "texto": "y"}}}, 400},
		{"criar coleção sem admin", "cangaceiro", "POST", "/v1/colecoes", map[string]any{"nome": "nova"}, 403},
		{"campo desconhecido", "cangaceiro", "PUT", "/v1/colecoes/cangaceiro/documentos/a", map[string]any{"titulo": "x", "texto": "y", "extra": 1}, 400},
	}
	for _, c := range casos {
		if st, out := e.req(c.quem, c.metodo, c.caminho, c.corpo); st != c.want {
			t.Errorf("%s: %d (esperado %d) %v", c.nome, st, c.want, out)
		}
	}
	if st, _ := e.req("", "GET", "/v1/saude", nil); st != 200 {
		t.Errorf("saúde sem token: %d", st)
	}
}

// ---------- ingestão ----------

func trechosDe(t *testing.T, col, id string) (sub string, cats []string, n int, subsTrecho []string) {
	t.Helper()
	ctx := context.Background()
	if err := pool.QueryRow(ctx, `SELECT subcolecao, categorias FROM documento WHERE colecao=$1 AND id_externo=$2`, col, id).Scan(&sub, &cats); err != nil {
		t.Fatal(err)
	}
	rows, _ := pool.Query(ctx, `SELECT t.subcolecao || '|' || array_to_string(t.categorias, ',') FROM trecho t JOIN documento d ON d.id=t.documento_id
		WHERE d.colecao=$1 AND d.id_externo=$2`, col, id)
	subsTrecho, _ = pgx.CollectRows(rows, pgx.RowTo[string])
	return sub, cats, len(subsTrecho), subsTrecho
}

func TestIngestao(t *testing.T) {
	e := novo(t, map[string]string{"cangaceiro": `{"estrategia":"registro","registro_teto_tokens":40,"chunk_tokens":50,"chunk_sobreposicao":5}`})
	texto := "# Achado\njenkins exposto sem autenticação na porta 8080, painel de administração aberto para qualquer um\n\n# Impacto\nexecução de comandos no servidor pelo console de scripts, com o usuário do serviço"
	e.put("cangaceiro", "cangaceiro", "d1", map[string]any{"titulo": "Jenkins", "texto": texto, "subcolecao": "missao:T-1", "categorias": []string{"fato"}})
	chamadas := e.emb.Chamadas()

	_, out := e.req("cangaceiro", "PUT", "/v1/colecoes/cangaceiro/documentos/d1", map[string]any{"titulo": "Jenkins", "texto": texto, "subcolecao": "missao:T-1", "categorias": []string{"fato"}})
	if out["estado"] != "inalterado" || e.emb.Chamadas() != chamadas {
		t.Fatalf("reenvio igual: %v, chamadas %d→%d", out, chamadas, e.emb.Chamadas())
	}

	st, out := e.req("cangaceiro", "PUT", "/v1/colecoes/cangaceiro/documentos/d1", map[string]any{"titulo": "Jenkins", "texto": texto, "subcolecao": "missao:T-2", "categorias": []string{"achado"}, "metadados": map[string]any{"severidade": "alta"}})
	if st != 200 || out["estado"] != "metadados" || e.emb.Chamadas() != chamadas {
		t.Fatalf("troca de subcoleção: %d %v chamadas %d→%d", st, out, chamadas, e.emb.Chamadas())
	}
	sub, cats, n, st2 := trechosDe(t, "cangaceiro", "d1")
	if sub != "missao:T-2" || !slices.Equal(cats, []string{"achado"}) {
		t.Fatalf("documento não mudou: %s %v", sub, cats)
	}
	for _, s := range st2 {
		if s != "missao:T-2|achado" {
			t.Fatalf("trecho com subcoleção/categoria antiga: %v", st2)
		}
	}
	_, ids, _ := e.buscar("cangaceiro", map[string]any{"consulta": "jenkins", "modo": "textual", "subcolecao": "missao:T-1"})
	igual(t, "sumiu da subcoleção antiga", ids)
	_, ids, _ = e.buscar("cangaceiro", map[string]any{"consulta": "jenkins", "modo": "textual", "subcolecao": "missao:T-2"})
	igual(t, "apareceu na nova", ids, "d1")
	var meta string
	pool.QueryRow(context.Background(), `SELECT metadados->>'severidade' FROM documento WHERE id_externo='d1'`).Scan(&meta)
	if meta != "alta" {
		t.Errorf("metadados não gravados: %q", meta)
	}

	// documento registro acima do teto (40 tokens) vira por_secao
	if n < 2 {
		t.Errorf("registro acima do teto deveria quebrar por seção: %d trecho(s)", n)
	}

	_, out = e.req("cangaceiro", "PUT", "/v1/colecoes/cangaceiro/documentos/d1", map[string]any{"titulo": "Jenkins 2", "texto": texto, "subcolecao": "missao:T-2", "categorias": []string{"achado"}})
	if out["estado"] != "reindexado" || e.emb.Chamadas() == chamadas {
		t.Fatalf("título novo deveria reindexar: %v", out)
	}

	novoTexto := "texto completamente novo sobre openssh"
	e.put("cangaceiro", "cangaceiro", "d1", map[string]any{"titulo": "Jenkins 2", "texto": novoTexto, "subcolecao": "missao:T-2"})
	var guardado string
	var nt int
	pool.QueryRow(context.Background(), `SELECT t.texto, (SELECT count(*) FROM trecho WHERE documento_id=d.id) FROM documento d JOIN documento_texto t ON t.documento_id=d.id WHERE d.id_externo='d1'`).Scan(&guardado, &nt)
	if guardado != novoTexto || nt != 1 {
		t.Fatalf("troca de texto: %q, %d trechos", guardado, nt)
	}
	_, ids, _ = e.buscar("cangaceiro", map[string]any{"consulta": "jenkins", "modo": "textual", "subcolecao": "missao:T-2"})
	igual(t, "trechos antigos sumiram", ids)
}

// ---------- busca ----------

func TestBusca(t *testing.T) {
	e := novo(t, map[string]string{"cangaceiro": `{"estrategia":"registro"}`})
	// vetores controlados: a pergunta parafraseada fica perto do trecho de SQLi
	e.emb.Fixar("concatenado na query", embedding.Base(dim, 3, 0.2))
	e.emb.Fixar("burlar a tela de entrada", embedding.Base(dim, 3, 0.25))
	e.put("cangaceiro", "cangaceiro", "sqli", map[string]any{"titulo": "Injeção", "texto": "o campo usuário é concatenado na query sem parametrização"})
	e.put("cangaceiro", "cangaceiro", "cve", map[string]any{"titulo": "PHP", "texto": "CVE-2026-109618 estouro de memória no unserialize"})
	e.put("cangaceiro", "cangaceiro", "ssh", map[string]any{"titulo": "SSH", "texto": "OpenSSH antigo com senha habilitada"})
	base := map[string]any{"colecoes": []string{"cangaceiro"}, "incluir_comum": false}
	com := func(extra map[string]any) map[string]any {
		m := maps(base)
		for k, v := range extra {
			m[k] = v
		}
		return m
	}

	_, ids, out := e.buscar("cangaceiro", com(map[string]any{"consulta": "CVE-2026-109618"}))
	if len(ids) == 0 || ids[0] != "cve" {
		t.Errorf("identificador exato: %v", ids)
	}
	tr := out["trechos"].([]any)[0].(map[string]any)
	if tr["rank_textual"] == nil {
		t.Errorf("identificador deveria vir pela textual: %v", tr)
	}
	for _, x := range out["trechos"].([]any) {
		m := x.(map[string]any)
		for _, k := range []string{"similaridade", "rank_semantico", "rank_textual"} {
			if _, ok := m[k]; !ok {
				t.Errorf("trecho sem %s", k)
			}
		}
	}

	_, ids, out = e.buscar("cangaceiro", com(map[string]any{"consulta": "como burlar a tela de entrada"}))
	if len(ids) == 0 || ids[0] != "sqli" {
		t.Errorf("parafraseada: %v", ids)
	}
	if tr := out["trechos"].([]any)[0].(map[string]any); tr["rank_semantico"] == nil || tr["similaridade"] == nil {
		t.Errorf("parafraseada deveria vir pela semântica: %v", tr)
	}

	_, ids, _ = e.buscar("cangaceiro", com(map[string]any{"consulta": "receita de bolo de cenoura"}))
	igual(t, "sem relação devolve vazio", ids)

	_, a, _ := e.buscar("cangaceiro", com(map[string]any{"consulta": "openssh senha memória"}))
	_, b, _ := e.buscar("cangaceiro", com(map[string]any{"consulta": "openssh senha memória"}))
	if !slices.Equal(a, b) || len(a) == 0 {
		t.Errorf("mesma consulta, ordens diferentes: %v %v", a, b)
	}

	// operador ou × e
	_, ids, _ = e.buscar("cangaceiro", com(map[string]any{"consulta": "openssh habilitada gelatina", "modo": "textual"}))
	igual(t, "ou acha com palavra a mais", ids, "ssh")
	if st, out := e.req("admin", "PATCH", "/v1/colecoes/cangaceiro", map[string]any{"textual_operador": "e"}); st != 200 {
		t.Fatalf("patch: %d %v", st, out)
	}
	_, ids, _ = e.buscar("cangaceiro", com(map[string]any{"consulta": "openssh habilitada gelatina", "modo": "textual"}))
	igual(t, "e não acha com palavra a mais", ids)
	_, ids, _ = e.buscar("cangaceiro", com(map[string]any{"consulta": "openssh habilitada", "modo": "textual"}))
	igual(t, "e acha com todas as palavras", ids, "ssh")
}

func maps(m map[string]any) map[string]any {
	c := map[string]any{}
	for k, v := range m {
		c[k] = v
	}
	return c
}

// ---------- busca textual ----------

func TestBuscaTextual(t *testing.T) {
	e := novo(t, map[string]string{"cangaceiro": `{"estrategia":"registro"}`})
	e.put("cangaceiro", "cangaceiro", "c1", map[string]any{"titulo": "CVE", "texto": "CVE-2025-12345 afeta o parser"})
	e.put("cangaceiro", "cangaceiro", "c2", map[string]any{"titulo": "CVE", "texto": "CVE-2026-109618 afeta o PHP"})
	e.put("cangaceiro", "cangaceiro", "w1", map[string]any{"titulo": "CWE", "texto": "CWE-798 credenciais embutidas. The value is of no use."})
	antes := e.emb.Chamadas()
	q := func(c string) (int, []string, map[string]any) {
		return e.buscar("cangaceiro", map[string]any{"consulta": c, "modo": "textual", "colecoes": []string{"cangaceiro"}})
	}
	_, ids, _ := q("CVE-2024-99999")
	igual(t, "CVE ausente", ids)
	_, ids, _ = q("CVE-2025-1")
	igual(t, "CVE-2025-1 não casa CVE-2025-12345", ids)
	_, ids, _ = q("CWE-79")
	igual(t, "CWE-79 não casa CWE-798", ids)
	_, ids, out := q("CWE-798")
	igual(t, "CWE-798 casa", ids, "w1")
	if out["trechos"].([]any)[0].(map[string]any)["similaridade"] != nil {
		t.Error("textual deveria devolver similaridade null")
	}
	_, ids, _ = q("o de the is of")
	igual(t, "só stopwords", ids)
	if e.emb.Chamadas() != antes {
		t.Error("modo textual chamou o embedder")
	}
	var lex string
	pool.QueryRow(context.Background(), `SELECT busca::text FROM trecho t JOIN documento d ON d.id=t.documento_id WHERE d.id_externo='w1'`).Scan(&lex)
	for _, sw := range []string{"'the'", "'is'", "'of'"} {
		if strings.Contains(lex, sw) {
			t.Errorf("stopword %s no tsvector: %s", sw, lex)
		}
	}
}

// ---------- config efetiva ----------

func TestConfigEfetiva(t *testing.T) {
	e := novo(t, map[string]string{"cangaceiro": `{"top_k":3,"similaridade_minima":0.7,"textual_operador":"e"}`})
	e.put("cangaceiro", "cangaceiro", "a", map[string]any{"titulo": "a", "texto": "jenkins"})
	_, _, out := e.buscar("cangaceiro", map[string]any{"consulta": "jenkins", "colecoes": []string{"cangaceiro", "comum"}})
	p := out["parametros"].(map[string]any)
	if p["origem"] != "colecao:cangaceiro" || p["top_k"] != float64(3) || p["similaridade_minima"] != 0.7 || p["textual_operador"] != "e" {
		t.Errorf("escopo [cangaceiro, comum]: %v", p)
	}
	_, _, out = e.buscar("painel", map[string]any{"consulta": "jenkins", "geral": true})
	if p := out["parametros"].(map[string]any); p["origem"] != "global" || p["top_k"] != float64(6) {
		t.Errorf("visão geral: %v", p)
	}
	_, _, out = e.buscar("cangaceiro", map[string]any{"consulta": "jenkins", "top_k": 9, "modo": "textual"})
	p = out["parametros"].(map[string]any)
	if p["top_k"] != float64(9) || p["modo"] != "textual" {
		t.Errorf("top_k/modo do corpo: %v", p)
	}
	var gravado []byte
	pool.QueryRow(context.Background(), `SELECT parametros FROM consulta_log WHERE id=$1`, int64(out["consulta_id"].(float64))).Scan(&gravado)
	var g map[string]any
	json.Unmarshal(gravado, &g)
	pj, _ := json.Marshal(p)
	gj, _ := json.Marshal(g)
	if string(pj) != string(gj) {
		t.Errorf("consulta_log.parametros %s ≠ resposta %s", gj, pj)
	}
}

// ---------- subida ----------

func TestDimensaoColuna(t *testing.T) {
	d, err := banco.DimensaoColuna(context.Background(), pool)
	if err != nil || d != dim {
		t.Fatalf("dimensão da coluna: %d %v", d, err)
	}
}

// ---------- subcoleção pequena numa base grande (seção 4) ----------

func TestSubcolecaoPequenaEmBaseGrande(t *testing.T) {
	e := novo(t, map[string]string{"cangaceiro": `{"similaridade_minima":-1,"top_k":20}`})
	e.bus.Global.HNSWMaxTuplas = 100
	ctx := context.Background()
	consulta := "consulta da missão alvo"
	e.emb.Fixar(consulta, embedding.Base(dim, 0))

	// 3000 trechos na base, perto da consulta; 5 na missao:T-42, longe dela.
	var docID int64
	if err := pool.QueryRow(ctx, `INSERT INTO documento (colecao, id_externo, titulo, hash_conteudo, modelo_embedding)
		VALUES ('cangaceiro','massa','massa','x','falso') RETURNING id`).Scan(&docID); err != nil {
		t.Fatal(err)
	}
	var linhas [][]any
	for i := 0; i < 3000; i++ {
		v := embedding.Base(dim, 0, float32(i%50)/100+0.01)
		linhas = append(linhas, []any{docID, "cangaceiro", "", i, fmt.Sprintf("base %d", i), pgvector.NewVector(v)})
	}
	if _, err := pool.CopyFrom(ctx, pgx.Identifier{"trecho"}, []string{"documento_id", "colecao", "subcolecao", "ordem", "conteudo", "embedding"}, pgx.CopyFromRows(linhas)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		e.emb.Fixar(fmt.Sprintf("longe %d", i), embedding.Base(dim, 500+i))
		e.put("cangaceiro", "cangaceiro", fmt.Sprintf("m%d", i), map[string]any{"titulo": "fato", "texto": fmt.Sprintf("longe %d", i), "subcolecao": "missao:T-42"})
	}
	if _, err := pool.Exec(ctx, `ANALYZE trecho`); err != nil {
		t.Fatal(err)
	}

	for _, modo := range []string{"semantico", "hibrido"} {
		_, ids, out := e.buscar("cangaceiro", map[string]any{"consulta": consulta, "modo": modo, "subcolecao": "missao:T-42"})
		igual(t, modo+" na subcoleção devolve os 5", ids, "m0", "m1", "m2", "m3", "m4")
		_ = out
		_, ids, _ = e.buscar("cangaceiro", map[string]any{"consulta": consulta, "modo": modo, "subcolecao": "missao:T-42", "incluir_base": true, "incluir_comum": false, "top_k": 100})
		n := 0
		for _, id := range ids {
			if strings.HasPrefix(id, "m") && len(id) == 2 {
				n++
			}
		}
		if n != 5 {
			t.Errorf("%s com incluir_base: %d dos 5 da subcoleção (%v)", modo, n, ids)
		}
	}

	// Controle: a query HNSW de base com o mesmo filtro de par devolve menos de 5.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	for _, s := range []string{`SET LOCAL enable_seqscan = off`, `SET LOCAL enable_bitmapscan = off`, `SET LOCAL enable_sort = off`,
		`SET LOCAL hnsw.ef_search = 100`, `SET LOCAL hnsw.iterative_scan = relaxed_order`, `SELECT set_config('hnsw.max_scan_tuples', '100', true)`} {
		if _, err := tx.Exec(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	vq := pgvector.NewVector(embedding.Base(dim, 0))
	controle := `SELECT id FROM trecho WHERE colecao = ANY($2::text[]) AND (colecao || '/' || subcolecao) = ANY($3::text[])
		ORDER BY embedding <=> $1::vector LIMIT 200`
	argsC := []any{vq, []string{"cangaceiro"}, []string{"cangaceiro/missao:T-42"}}
	rows, err := tx.Query(ctx, "EXPLAIN "+controle, argsC...)
	if err != nil {
		t.Fatal(err)
	}
	plano, _ := pgx.CollectRows(rows, pgx.RowTo[string])
	if !strings.Contains(strings.Join(plano, "\n"), "trecho_embedding_hnsw") {
		t.Fatalf("controle não usa o HNSW:\n%s", strings.Join(plano, "\n"))
	}
	rows, err = tx.Query(ctx, controle, argsC...)
	if err != nil {
		t.Fatal(err)
	}
	achados, _ := pgx.CollectRows(rows, pgx.RowTo[int64])
	if len(achados) >= 5 {
		t.Errorf("controle achou %d: o cenário não reproduz o problema que a busca exata resolve", len(achados))
	}
}

func TestListarDocumentos(t *testing.T) {
	e := novo(t, nil)
	e.put("cangaceiro", "cangaceiro", "a:1", map[string]any{"titulo": "A", "texto": "x", "metadados": map[string]any{"registro": map[string]any{"n": 7}}})
	e.put("cangaceiro", "cangaceiro", "a:2", map[string]any{"titulo": "B", "texto": "y", "subcolecao": "missao:T-1"})
	e.put("cangaceiro", "cangaceiro", "a:3", map[string]any{"titulo": "C", "texto": "z"})
	e.put("batedor", "batedor", "b:1", map[string]any{"titulo": "D", "texto": "w"})

	var ids []string
	cursor, paginas := 0, 0
	for {
		st, r := e.req("cangaceiro", "GET", fmt.Sprintf("/v1/colecoes/cangaceiro/documentos?limite=2&apos=%d", cursor), nil)
		if st != 200 {
			t.Fatalf("status %d: %v", st, r)
		}
		for _, d := range r["documentos"].([]any) {
			m := d.(map[string]any)
			ids = append(ids, m["id_externo"].(string)+"|"+m["subcolecao"].(string))
			if m["id_externo"] == "a:1" && fmt.Sprint(m["metadados"]) != "map[registro:map[n:7]]" {
				t.Fatalf("metadados: %v", m["metadados"])
			}
		}
		paginas++
		if cursor = int(r["proximo"].(float64)); cursor == 0 {
			break
		}
	}
	if paginas != 2 || !slices.Equal(ids, []string{"a:1|", "a:2|missao:T-1", "a:3|"}) {
		t.Fatalf("páginas=%d ids=%v", paginas, ids)
	}
	for _, c := range []struct {
		quem, rota string
		quer       int
	}{
		{"painel", "/v1/colecoes/cangaceiro/documentos", 403},
		{"semcomum", "/v1/colecoes/cangaceiro/documentos", 403},
		{"batedor", "/v1/colecoes/cangaceiro/documentos", 403},
		{"cangaceiro", "/v1/colecoes/cangaceiro/documentos?limite=0", 400},
		{"cangaceiro", "/v1/colecoes/cangaceiro/documentos?apos=x", 400},
		{"admin", "/v1/colecoes/naoexiste/documentos", 404},
	} {
		if st, _ := e.req(c.quem, "GET", c.rota, nil); st != c.quer {
			t.Errorf("%s %s: %d, quero %d", c.quem, c.rota, st, c.quer)
		}
	}
}
