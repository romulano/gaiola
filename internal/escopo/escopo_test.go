package escopo

import (
	"errors"
	"slices"
	"testing"

	"gaiola/internal/acesso"
)

var existentes = []string{"cangaceiro", "batedor", "comum"}

var (
	cang   = &acesso.Permissao{Nome: "cangaceiro", Le: []string{"cangaceiro", "comum"}, Escreve: []string{"cangaceiro"}}
	semCom = &acesso.Permissao{Nome: "x", Le: []string{"cangaceiro"}, Escreve: []string{"cangaceiro"}}
	painel = &acesso.Permissao{Nome: "painel", Le: []string{"*"}, Geral: true}
)

func ptr(b bool) *bool { return &b }

func status(t *testing.T, err error) int {
	t.Helper()
	var e *Erro
	if !errors.As(err, &e) {
		t.Fatalf("erro sem status: %v", err)
	}
	return e.Status
}

func TestSemSubcolecaoNaoVeSubcolecao(t *testing.T) {
	r, err := Resolver(cang, Pedido{Colecoes: []string{"cangaceiro"}}, existentes)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.Pares, []string{"cangaceiro/", "comum/"}) || r.Principal != "cangaceiro" {
		t.Fatalf("%+v", r)
	}
}

func TestSubcolecaoIsolada(t *testing.T) {
	r, err := Resolver(cang, Pedido{Subcolecao: "missao:T-42", IncluirComum: ptr(true)}, existentes)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.Pares, []string{"cangaceiro/missao:T-42"}) || r.Principal != "cangaceiro" {
		t.Fatalf("subcoleção sem incluir_base não pode ver base nem comum: %+v", r)
	}
}

func TestIncluirBase(t *testing.T) {
	r, _ := Resolver(cang, Pedido{Subcolecao: "missao:T-42", IncluirBase: true}, existentes)
	if !slices.Equal(r.Pares, []string{"cangaceiro/missao:T-42", "cangaceiro/", "comum/"}) {
		t.Fatalf("%+v", r.Pares)
	}
	r, _ = Resolver(cang, Pedido{Subcolecao: "missao:T-42", IncluirBase: true, IncluirComum: ptr(false)}, existentes)
	if !slices.Equal(r.Pares, []string{"cangaceiro/missao:T-42", "cangaceiro/"}) {
		t.Fatalf("%+v", r.Pares)
	}
	for _, p := range r.Pares {
		if p[:7] == "batedor" {
			t.Fatal("outra coleção entrou")
		}
	}
}

func TestColecaoAlvo(t *testing.T) {
	r, err := Resolver(cang, Pedido{Colecoes: []string{"cangaceiro", "comum"}, Subcolecao: "missao:T-1"}, existentes)
	if err != nil || r.Principal != "cangaceiro" {
		t.Fatalf("%+v %v", r, err)
	}
	admin := &acesso.Permissao{Le: []string{"*"}}
	_, err = Resolver(admin, Pedido{Colecoes: []string{"cangaceiro", "batedor"}, Subcolecao: "missao:T-1"}, existentes)
	if status(t, err) != 400 {
		t.Fatal("duas coleções-alvo deveriam dar 400")
	}
	_, err = Resolver(painel, Pedido{Subcolecao: "missao:T-1"}, existentes)
	if status(t, err) != 400 {
		t.Fatal("painel sem coleção própria deveria dar 400")
	}
}

func TestPainelSemColecoesNemGeral(t *testing.T) {
	_, err := Resolver(painel, Pedido{}, existentes)
	if status(t, err) != 400 {
		t.Fatal("esperava 400")
	}
}

func TestComumIlegivel(t *testing.T) {
	r, err := Resolver(semCom, Pedido{Colecoes: []string{"cangaceiro"}, IncluirComum: ptr(true)}, existentes)
	if err != nil || slices.Contains(r.Colecoes, "comum") {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestGeral(t *testing.T) {
	_, err := Resolver(painel, Pedido{Geral: true, Subcolecao: "missao:T-1"}, existentes)
	if status(t, err) != 400 {
		t.Fatal("geral+subcolecao deveria dar 400")
	}
	r, err := Resolver(painel, Pedido{Geral: true}, existentes)
	if err != nil || !slices.Equal(r.Pares, []string{"batedor/", "cangaceiro/", "comum/"}) || r.Principal != "" {
		t.Fatalf("%+v %v", r, err)
	}
	_, err = Resolver(cang, Pedido{Geral: true}, existentes)
	if status(t, err) != 403 {
		t.Fatal("token sem geral deveria dar 403")
	}
}

func TestIncluirBaseSemSubcolecao(t *testing.T) {
	_, err := Resolver(cang, Pedido{IncluirBase: true}, existentes)
	if status(t, err) != 400 {
		t.Fatal("esperava 400")
	}
}

func TestForaDoToken(t *testing.T) {
	_, err := Resolver(cang, Pedido{Colecoes: []string{"batedor"}}, existentes)
	if status(t, err) != 403 {
		t.Fatal("esperava 403")
	}
	_, err = Resolver(cang, Pedido{Colecoes: []string{"batedor"}, Subcolecao: "missao:T-1"}, existentes)
	if status(t, err) != 403 {
		t.Fatal("esperava 403")
	}
	_, err = Resolver(cang, Pedido{Colecoes: []string{"a/b"}}, existentes)
	if status(t, err) != 400 {
		t.Fatal("esperava 400")
	}
	_, err = Resolver(painel, Pedido{Colecoes: []string{"naoexiste"}}, existentes)
	if status(t, err) != 404 {
		t.Fatal("esperava 404")
	}
}

func TestSubcolecaoFormato(t *testing.T) {
	for _, s := range []string{"missao:T-42", "alvo:laravel.framework@v11.9.0"} {
		if !SubcolecaoValida(s) {
			t.Errorf("%s deveria valer", s)
		}
	}
	for _, s := range []string{"", "Missao", "a/b", "../x", "a b"} {
		if SubcolecaoValida(s) {
			t.Errorf("%q não deveria valer", s)
		}
	}
}
