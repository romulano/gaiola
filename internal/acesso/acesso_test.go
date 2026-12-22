package acesso

import "testing"

const exemplo = `{"chamadores":{
 "cangaceiro":{"le":["cangaceiro","comum"],"escreve":["cangaceiro"]},
 "painel":{"le":["*"],"escreve":[],"geral":true},
 "batedor":{"le":["batedor"],"escreve":["batedor"]}}}`

func TestCarregarEAutenticar(t *testing.T) {
	a, desat, err := carregar([]byte(exemplo), map[string]string{"cangaceiro": "token-c", "painel": "token-p"})
	if err != nil {
		t.Fatal(err)
	}
	if len(desat) != 1 || desat[0] != "batedor" {
		t.Fatalf("batedor sem token deveria ficar desativado: %v", desat)
	}
	p := a.Autenticar("token-c")
	if p == nil || p.Nome != "cangaceiro" || !p.PodeEscrever("cangaceiro") || p.PodeEscrever("comum") || p.LeTudo() {
		t.Fatalf("%+v", p)
	}
	if a.Autenticar("") != nil || a.Autenticar("outro") != nil {
		t.Fatal("token desconhecido autenticou")
	}
	pp := a.Autenticar("token-p")
	if !pp.LeTudo() || !pp.PodeLer("qualquer") || pp.PodeEscrever("qualquer") || len(pp.Proprias()) != 0 {
		t.Fatalf("%+v", pp)
	}
}

func TestCampoDesconhecido(t *testing.T) {
	if _, _, err := carregar([]byte(`{"chamadores":{"a":{"le":[],"escreve":[],"extra":1}}}`), nil); err == nil {
		t.Fatal("campo desconhecido deveria recusar")
	}
}

func TestTokenDuplicado(t *testing.T) {
	if _, _, err := carregar([]byte(exemplo), map[string]string{"cangaceiro": "x", "painel": "x"}); err == nil {
		t.Fatal("token duplicado deveria recusar")
	}
}

func TestColecaoInvalida(t *testing.T) {
	if _, _, err := carregar([]byte(`{"chamadores":{"a":{"le":["a/b"],"escreve":[]}}}`), nil); err == nil {
		t.Fatal("coleção inválida deveria recusar")
	}
	for _, s := range []string{"a/b", "", "A", "../x", "-a"} {
		if ColecaoValida(s) {
			t.Errorf("%q não deveria valer", s)
		}
	}
}
