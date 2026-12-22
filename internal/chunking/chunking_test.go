package chunking

import (
	"strings"
	"testing"
)

func TestRegistroAbaixoDoTeto(t *testing.T) {
	c := Padrao()
	c.Estrategia = "registro"
	ts := Quebrar("# A\ntexto curto\n# B\noutro", c)
	if len(ts) != 1 {
		t.Fatalf("registro deveria virar um trecho: %d", len(ts))
	}
}

func TestRegistroAcimaDoTetoViraPorSecao(t *testing.T) {
	c := Padrao()
	c.Estrategia = "registro"
	c.RegistroTetoTokens = 10
	ts := Quebrar("# Um\n"+strings.Repeat("palavra ", 20)+"\n# Dois\n"+strings.Repeat("termo ", 20), c)
	if len(ts) != 2 || ts[0].Secao != "Um" || ts[1].Secao != "Dois" || ts[1].Ordem != 1 {
		t.Fatalf("%+v", ts)
	}
}

func TestTituloDentroDeCodigoNaoQuebra(t *testing.T) {
	ts := Quebrar("# Sec\n```\n# comentario de shell\n```\nfim", Padrao())
	if len(ts) != 1 || !strings.Contains(ts[0].Conteudo, "# comentario") {
		t.Fatalf("%+v", ts)
	}
}

func TestDividirComSobreposicao(t *testing.T) {
	c := Config{Estrategia: "por_secao", ChunkTokens: 50, ChunkSobreposicao: 10, RegistroTetoTokens: 100}
	var paras []string
	for i := 0; i < 30; i++ {
		paras = append(paras, strings.Repeat("x", 60))
	}
	ts := Quebrar(strings.Join(paras, "\n\n"), c)
	if len(ts) < 2 {
		t.Fatalf("deveria quebrar: %d", len(ts))
	}
	for _, tr := range ts {
		if Tokens(tr.Conteudo) > c.ChunkTokens+c.ChunkSobreposicao+20 {
			t.Fatalf("trecho grande demais: %d tokens", Tokens(tr.Conteudo))
		}
	}
}

func TestVazioECabecalho(t *testing.T) {
	if Quebrar("  \r\n ", Padrao()) != nil {
		t.Fatal("vazio deveria dar nil")
	}
	if Cabecalho("cangaceiro", "T", "S") != "[cangaceiro] T › S" || Cabecalho("c", "T", "") != "[c] T" {
		t.Fatal("cabeçalho")
	}
}

func TestValidar(t *testing.T) {
	if Padrao().Validar() != nil {
		t.Fatal("padrão inválido")
	}
	c := Padrao()
	c.ChunkSobreposicao = c.ChunkTokens
	if c.Validar() == nil {
		t.Fatal("sobreposição >= chunk deveria falhar")
	}
}
