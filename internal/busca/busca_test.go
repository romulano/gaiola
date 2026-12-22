package busca

import (
	"strings"
	"testing"

	"github.com/pgvector/pgvector-go"

	"gaiola/internal/escopo"
)

// Numa base com estatísticas favoráveis o planejador escolhe o trecho_par sozinho e a busca de
// subcoleção acerta mesmo usando o HNSW; o teste de integração não pegaria a regressão. Aqui a
// garantia é estrutural: sem incluir_base a subcoleção nunca passa pelo índice vetorial.
func TestSQLSubcolecaoNaoUsaHNSW(t *testing.T) {
	v := pgvector.NewVector(make([]float32, 4))
	par := Parametros{Modo: "semantico", TopK: 5, SimilaridadeMinima: 0.5, TextualOperador: "ou"}

	sub := &escopo.Resultado{Colecoes: []string{"c"}, Pares: []string{"c/missao:T-1"}, Principal: "c", Subcolecao: "missao:T-1", ParSub: "c/missao:T-1"}
	sql, _, hnsw := montar(sub, Pedido{}, par, &v)
	if hnsw || !strings.Contains(sql, ") + 0") || strings.Contains(sql, "cand_base") {
		t.Fatalf("subcoleção sem incluir_base tem de ser exata (sem HNSW):\n%s", sql)
	}

	sub.Base = true
	sub.Pares = append(sub.Pares, "c/")
	sql, _, hnsw = montar(sub, Pedido{}, par, &v)
	if !hnsw || !strings.Contains(sql, "cand_sub") || !strings.Contains(sql, "cand_base") {
		t.Fatalf("incluir_base: exata na subcoleção + HNSW na base:\n%s", sql)
	}
	ini := strings.Index(sql, "cand AS")
	if ini < 0 || strings.Contains(sql[ini:strings.Index(sql[ini:], ")")+ini], "LIMIT") {
		t.Fatalf("a união não pode cortar por distância (a base expulsaria a subcoleção):\n%s", sql)
	}

	base := &escopo.Resultado{Colecoes: []string{"c"}, Pares: []string{"c/"}, Principal: "c"}
	sql, _, hnsw = montar(base, Pedido{}, par, &v)
	if !hnsw || strings.Contains(sql, ") + 0") {
		t.Fatalf("busca na base usa o HNSW:\n%s", sql)
	}

	par.Modo = "textual"
	sql, _, hnsw = montar(base, Pedido{Consulta: "x"}, par, nil)
	if hnsw || strings.Contains(sql, "<=>") {
		t.Fatalf("textual não toca no vetor:\n%s", sql)
	}
}
