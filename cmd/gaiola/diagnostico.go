package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"gaiola/internal/config"
)

// diagnostico prova a stack de ponta a ponta com o modelo real (PLANO.md, seção 12): saúde,
// coleção de teste, ingestão, busca em cada modo, isolamento de subcoleção e limpeza.
func diagnostico(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("diagnostico", flag.ExitOnError)
	base := fs.String("url", "http://127.0.0.1:8080", "URL da API")
	fs.Parse(args)
	tok := os.Getenv("GAIOLA_TOKEN_ADMIN")
	if tok == "" {
		return fmt.Errorf("GAIOLA_TOKEN_ADMIN ausente")
	}
	col := fmt.Sprintf("diag-%d", time.Now().Unix())
	falhas := 0
	ok := func(cond bool, f string, a ...any) {
		estado := "OK    "
		if !cond {
			estado = "FALHA "
			falhas++
		}
		fmt.Printf("%s %s\n", estado, fmt.Sprintf(f, a...))
	}
	aviso := func(f string, a ...any) { fmt.Printf("AVISO  %s\n", fmt.Sprintf(f, a...)) }
	cli := &http.Client{Timeout: 2 * time.Minute}
	req := func(metodo, caminho string, corpo any) (int, map[string]any) {
		var b io.Reader
		if corpo != nil {
			j, _ := json.Marshal(corpo)
			b = bytes.NewReader(j)
		}
		r, _ := http.NewRequestWithContext(ctx, metodo, *base+caminho, b)
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("Content-Type", "application/json")
		resp, err := cli.Do(r)
		if err != nil {
			return 0, map[string]any{"erro": err.Error()}
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	ids := func(out map[string]any) []string {
		var r []string
		lista, _ := out["trechos"].([]any)
		for _, t := range lista {
			m, _ := t.(map[string]any)
			d, _ := m["documento"].(map[string]any)
			r = append(r, fmt.Sprint(d["id_externo"]))
		}
		return r
	}
	primeiro := func(out map[string]any) (string, any) {
		lista, _ := out["trechos"].([]any)
		if len(lista) == 0 {
			return "", nil
		}
		m, _ := lista[0].(map[string]any)
		d, _ := m["documento"].(map[string]any)
		return fmt.Sprint(d["id_externo"]), m["similaridade"]
	}

	st, out := req("GET", "/v1/saude", nil)
	ok(st == 200, "saúde: %d %v", st, out)
	st, _ = req("POST", "/v1/colecoes", map[string]any{"nome": col, "descricao": "diagnóstico", "config": map[string]any{"estrategia": "registro"}})
	ok(st == 201, "cria coleção %s: %d", col, st)
	defer limpar(col)

	docs := map[string]map[string]any{
		"tecnica:sqli": {"titulo": "Injeção de SQL no login", "texto": "O campo usuário do formulário de autenticação é concatenado na query SQL sem parametrização, permitindo burlar o login com ' OR 1=1.", "categorias": []string{"tecnica"}},
		"cve:php":      {"titulo": "CVE-2026-109618 no PHP", "texto": "CVE-2026-109618: estouro de memória no interpretador PHP durante unserialize de dados controlados pelo atacante.", "categorias": []string{"cve"}},
		"fato:t1":      {"titulo": "Jenkins exposto", "texto": "A porta 8080 do alvo responde com o painel do Jenkins sem autenticação.", "subcolecao": "missao:T-1"},
		"fato:t2":      {"titulo": "OpenSSH antigo", "texto": "A porta 22 do alvo anuncia OpenSSH 9.6 com autenticação por senha habilitada.", "subcolecao": "missao:T-2"},
	}
	for id, d := range docs {
		st, out := req("PUT", "/v1/colecoes/"+col+"/documentos/"+id, d)
		ok(st == 201, "ingere %s: %d %v", id, st, out["estado"])
	}
	st, out = req("PUT", "/v1/colecoes/"+col+"/documentos/cve:php", docs["cve:php"])
	ok(st == 200 && out["estado"] == "inalterado", "reenvio igual não reindexa: %v", out["estado"])

	b := func(extra map[string]any) map[string]any {
		m := map[string]any{"colecoes": []string{col}, "incluir_comum": false}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	st, out = req("POST", "/v1/buscar", b(map[string]any{"consulta": "como burlar a tela de autenticação injetando código no banco de dados", "modo": "semantico"}))
	id, sim := primeiro(out)
	ok(st == 200 && id == "tecnica:sqli", "semântica parafraseada acha a técnica: %s (similaridade %v)", id, sim)
	st, out = req("POST", "/v1/buscar", b(map[string]any{"consulta": "CVE-2026-109618", "modo": "textual"}))
	ok(st == 200 && strings.Join(ids(out), ",") == "cve:php", "textual por identificador exato: %v", ids(out))
	st, out = req("POST", "/v1/buscar", b(map[string]any{"consulta": "CVE-2026-1096", "modo": "textual"}))
	ok(st == 200 && len(ids(out)) == 0, "textual não casa prefixo de CVE: %v", ids(out))
	st, out = req("POST", "/v1/buscar", b(map[string]any{"consulta": "unserialize CVE-2026-109618"}))
	id, _ = primeiro(out)
	ok(st == 200 && id == "cve:php", "híbrida: %v", ids(out))
	st, out = req("POST", "/v1/buscar", b(map[string]any{"consulta": "Jenkins painel exposto", "subcolecao": "missao:T-1"}))
	ok(st == 200 && strings.Join(ids(out), ",") == "fato:t1", "subcoleção missao:T-1 só vê a própria missão: %v", ids(out))
	st, out = req("POST", "/v1/buscar", b(map[string]any{"consulta": "Jenkins painel exposto"}))
	ok(st == 200 && !strings.Contains(strings.Join(ids(out), ","), "fato:"), "busca sem subcoleção não vê missões: %v", ids(out))
	st, out = req("POST", "/v1/buscar", b(map[string]any{"consulta": "receita de bolo de cenoura com cobertura de chocolate", "modo": "semantico"}))
	if st == 200 && len(ids(out)) > 0 {
		_, sim = primeiro(out)
		aviso("consulta sem relação voltou %v (similaridade %v): calibre similaridade_minima na F4", ids(out), sim)
	} else {
		ok(st == 200, "consulta sem relação volta vazia")
	}
	st, out = req("DELETE", "/v1/colecoes/"+col+"/subcolecoes/missao:T-1", nil)
	ok(st == 200 && fmt.Sprint(out["documentos_apagados"]) == "1", "apaga missao:T-1: %v", out)
	st, out = req("POST", "/v1/buscar", b(map[string]any{"consulta": "OpenSSH senha", "subcolecao": "missao:T-2"}))
	ok(st == 200 && strings.Join(ids(out), ",") == "fato:t2", "missao:T-2 intacta: %v", ids(out))

	if falhas > 0 {
		return fmt.Errorf("%d falha(s) no diagnóstico", falhas)
	}
	fmt.Println("tudo passou")
	return nil
}

// limpar apaga a coleção de diagnóstico direto no banco (a API não apaga coleções).
func limpar(col string) {
	cfg, err := config.Ler()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, cfg.PostgresURL)
	if err != nil {
		return
	}
	defer pool.Close()
	pool.Exec(ctx, `DELETE FROM documento WHERE colecao = $1`, col)
	pool.Exec(ctx, `DELETE FROM consulta_log WHERE $1 = ANY(escopo)`, col)
	pool.Exec(ctx, `DELETE FROM colecao WHERE nome = $1`, col)
}
