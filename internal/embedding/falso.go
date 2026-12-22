package embedding

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"strings"
	"sync"
	"sync/atomic"
)

// Falso é um embedder determinístico para testes: hash do texto → vetor unitário. Vetores
// controlados (quando o teste precisa de semelhança) entram por Fixar, casando por substring.
type Falso struct {
	Dim      int
	chamadas atomic.Int64
	textos   atomic.Int64
	mu       sync.Mutex
	fixos    []fixo
}

type fixo struct {
	trecho string
	vetor  []float32
}

func NovoFalso(dim int) *Falso { return &Falso{Dim: dim} }

func (f *Falso) Modelo() string { return "falso" }

// Chamadas é quantas vezes Embed foi chamado; Textos, quantos textos no total.
func (f *Falso) Chamadas() int64 { return f.chamadas.Load() }
func (f *Falso) Textos() int64   { return f.textos.Load() }

// Fixar faz todo texto que contém `trecho` receber `vetor` (normalizado). O primeiro fixo que
// casa vence.
func (f *Falso) Fixar(trecho string, vetor []float32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fixos = append(f.fixos, fixo{trecho, normalizar(vetor)})
}

func (f *Falso) Embed(_ context.Context, textos []string) ([][]float32, error) {
	f.chamadas.Add(1)
	f.textos.Add(int64(len(textos)))
	out := make([][]float32, len(textos))
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, t := range textos {
		out[i] = f.vetor(t)
	}
	return out, nil
}

func (f *Falso) vetor(t string) []float32 {
	for _, x := range f.fixos {
		if strings.Contains(t, x.trecho) {
			v := make([]float32, f.Dim)
			copy(v, x.vetor)
			return v
		}
	}
	v := make([]float32, f.Dim)
	semente := sha256.Sum256([]byte(t))
	for i := range v {
		h := sha256.Sum256(append(semente[:], byte(i), byte(i>>8)))
		v[i] = float32(int32(binary.LittleEndian.Uint32(h[:4]))) / math.MaxInt32
	}
	return normalizar(v)
}

// Base devolve um vetor unitário no eixo i (útil para montar semelhanças controladas).
func Base(dim, i int, extra ...float32) []float32 {
	v := make([]float32, dim)
	v[i%dim] = 1
	for j, x := range extra {
		v[(i+1+j)%dim] = x
	}
	return normalizar(v)
}

func normalizar(v []float32) []float32 {
	var s float64
	for _, x := range v {
		s += float64(x) * float64(x)
	}
	if s == 0 {
		return v
	}
	n := float32(math.Sqrt(s))
	out := make([]float32, len(v))
	for i, x := range v {
		out[i] = x / n
	}
	return out
}
