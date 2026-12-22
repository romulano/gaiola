package embedding

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func servidor(t *testing.T, dim int, status int, corpo string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/version" {
			w.Write([]byte(`{"version":"x"}`))
			return
		}
		if status != 200 {
			w.WriteHeader(status)
			w.Write([]byte(corpo))
			return
		}
		var req struct {
			Input []string `json:"input"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		type item struct {
			Index     int       `json:"index"`
			Embedding []float32 `json:"embedding"`
		}
		var out struct {
			Data []item `json:"data"`
		}
		for i := len(req.Input) - 1; i >= 0; i-- { // ordem invertida: o cliente usa index
			v := make([]float32, dim)
			v[0] = float32(i)
			out.Data = append(out.Data, item{i, v})
		}
		json.NewEncoder(w).Encode(out)
	}))
}

func TestEmbedLotesEOrdem(t *testing.T) {
	s := servidor(t, 4, 200, "")
	defer s.Close()
	c := NovoCliente(s.URL+"/v1/embeddings", "m")
	textos := make([]string, Lote+3)
	vs, err := c.Embed(context.Background(), textos)
	if err != nil || len(vs) != Lote+3 || vs[2][0] != 2 || vs[Lote+1][0] != 1 {
		t.Fatalf("%v %d", err, len(vs))
	}
	if c.Ping(context.Background()) != nil {
		t.Fatal("ping")
	}
}

func TestSubidaDimensaoErrada(t *testing.T) {
	s := servidor(t, 768, 200, "")
	defer s.Close()
	err := ConferirSubida(context.Background(), NovoCliente(s.URL, "m"), 1024, time.Second, func(time.Duration) {})
	if err == nil || !strings.Contains(err.Error(), "dimensão") {
		t.Fatal(err)
	}
}

func TestSubidaModeloAusente(t *testing.T) {
	s := servidor(t, 0, 404, `{"error":"model \"bge-m3:567m\" not found, try pulling it first"}`)
	defer s.Close()
	err := ConferirSubida(context.Background(), NovoCliente(s.URL, "bge-m3:567m"), 1024, time.Minute, func(time.Duration) {})
	if err == nil || !strings.Contains(err.Error(), "rode make modelo") {
		t.Fatal(err)
	}
}

func TestSubidaOllamaForaReTentaEDesiste(t *testing.T) {
	s := servidor(t, 0, 200, "")
	url := s.URL
	s.Close() // conexão recusada
	var pausas []time.Duration
	c := NovoCliente(url, "m")
	err := ConferirSubida(context.Background(), c, 1024, 30*time.Second, func(d time.Duration) { pausas = append(pausas, d) })
	if !errors.Is(err, ErrIndisponivel) {
		t.Fatal(err)
	}
	if len(pausas) < 3 || pausas[0] != time.Second || pausas[1] != 2*time.Second {
		t.Fatalf("backoff: %v", pausas)
	}
	var total time.Duration
	for _, p := range pausas {
		total += p
	}
	if total > 30*time.Second {
		t.Fatalf("passou do limite: %v", total)
	}
}

func TestSubidaOllamaVoltaNoMeio(t *testing.T) {
	falhas := 2
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if falhas > 0 {
			falhas--
			w.WriteHeader(503)
			return
		}
		w.Write([]byte(`{"data":[{"index":0,"embedding":[0,0,0,0]}]}`))
	}))
	defer s.Close()
	if err := ConferirSubida(context.Background(), NovoCliente(s.URL, "m"), 4, time.Minute, func(time.Duration) {}); err != nil {
		t.Fatal(err)
	}
}

func TestFalsoDeterministico(t *testing.T) {
	f := NovoFalso(8)
	a, _ := f.Embed(context.Background(), []string{"x", "y"})
	b, _ := f.Embed(context.Background(), []string{"x"})
	if a[0][0] != b[0][0] || f.Chamadas() != 2 || f.Textos() != 3 {
		t.Fatal("falso")
	}
	f.Fixar("z", Base(8, 1))
	c, _ := f.Embed(context.Background(), []string{"z"})
	if c[0][1] == 0 {
		t.Fatal("Fixar")
	}
}
