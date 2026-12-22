package auditoria

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
)

// Tetos do parser: o modelo real (bge-m3:567m) tem arrays de 250.002 itens e um array de bytes
// de 237.539; os tetos dão folga sem deixar um arquivo hostil pedir memória sem limite.
const (
	ggufMaxItensArray = 1_000_000
	ggufMaxString     = 1 << 20
	ggufMaxChaves     = 100_000
	ggufMaxTensores   = 1_000_000
	ggufMaxDimensoes  = 8
)

const (
	ggufUint8 = iota
	ggufInt8
	ggufUint16
	ggufInt16
	ggufUint32
	ggufInt32
	ggufFloat32
	ggufBool
	ggufString
	ggufArray
	ggufUint64
	ggufInt64
	ggufFloat64
)

// CabecalhoGGUF guarda só o que a auditoria confere; o modelo nunca é carregado.
type CabecalhoGGUF struct {
	Versao        uint32
	NumTensores   uint64
	Escalares     map[string]any // chaves de valor simples; arrays e strings longas não entram
	Chaves        map[string]bool
	TiposTensores map[uint32]int
}

type leitorGGUF struct {
	r *bufio.Reader
}

func (l *leitorGGUF) u32() (uint32, error) {
	var b [4]byte
	if _, err := io.ReadFull(l.r, b[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b[:]), nil
}

func (l *leitorGGUF) u64() (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(l.r, b[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b[:]), nil
}

func (l *leitorGGUF) str() (string, error) {
	n, err := l.u64()
	if err != nil {
		return "", err
	}
	if n > ggufMaxString {
		return "", fmt.Errorf("string de %d bytes acima do teto", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(l.r, b); err != nil {
		return "", err
	}
	return string(b), nil
}

func tamanhoEscalar(t uint32) int {
	switch t {
	case ggufUint8, ggufInt8, ggufBool:
		return 1
	case ggufUint16, ggufInt16:
		return 2
	case ggufUint32, ggufInt32, ggufFloat32:
		return 4
	case ggufUint64, ggufInt64, ggufFloat64:
		return 8
	}
	return 0
}

func (l *leitorGGUF) escalar(t uint32) (any, error) {
	n := tamanhoEscalar(t)
	if n == 0 {
		return nil, fmt.Errorf("tipo GGUF desconhecido %d", t)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(l.r, b); err != nil {
		return nil, err
	}
	switch t {
	case ggufUint8:
		return uint64(b[0]), nil
	case ggufInt8:
		return int64(int8(b[0])), nil
	case ggufBool:
		return b[0] != 0, nil
	case ggufUint16:
		return uint64(binary.LittleEndian.Uint16(b)), nil
	case ggufInt16:
		return int64(int16(binary.LittleEndian.Uint16(b))), nil
	case ggufUint32:
		return uint64(binary.LittleEndian.Uint32(b)), nil
	case ggufInt32:
		return int64(int32(binary.LittleEndian.Uint32(b))), nil
	case ggufFloat32:
		return float64(math.Float32frombits(binary.LittleEndian.Uint32(b))), nil
	case ggufUint64:
		return binary.LittleEndian.Uint64(b), nil
	case ggufInt64:
		return int64(binary.LittleEndian.Uint64(b)), nil
	default:
		return math.Float64frombits(binary.LittleEndian.Uint64(b)), nil
	}
}

// valor lê um valor do tipo t; arrays são percorridos e descartados (sem aninhamento).
func (l *leitorGGUF) valor(t uint32) (any, error) {
	switch t {
	case ggufString:
		return l.str()
	case ggufArray:
		et, err := l.u32()
		if err != nil {
			return nil, err
		}
		n, err := l.u64()
		if err != nil {
			return nil, err
		}
		if n > ggufMaxItensArray {
			return nil, fmt.Errorf("array de %d itens acima do teto", n)
		}
		if et == ggufArray {
			return nil, errors.New("array aninhado não é aceito")
		}
		if et == ggufString {
			for i := uint64(0); i < n; i++ {
				if _, err := l.str(); err != nil {
					return nil, err
				}
			}
			return nil, nil
		}
		sz := tamanhoEscalar(et)
		if sz == 0 {
			return nil, fmt.Errorf("tipo de array GGUF desconhecido %d", et)
		}
		if _, err := io.CopyN(io.Discard, l.r, int64(n)*int64(sz)); err != nil {
			return nil, err
		}
		return nil, nil
	default:
		return l.escalar(t)
	}
}

// LerCabecalhoGGUF lê o cabeçalho (metadados e descrição dos tensores) sem ler os pesos.
func LerCabecalhoGGUF(caminho string) (*CabecalhoGGUF, error) {
	f, err := os.Open(caminho)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return lerCabecalhoGGUF(f)
}

func lerCabecalhoGGUF(r io.Reader) (*CabecalhoGGUF, error) {
	l := &leitorGGUF{r: bufio.NewReaderSize(r, 1<<20)}
	var magic [4]byte
	if _, err := io.ReadFull(l.r, magic[:]); err != nil {
		return nil, err
	}
	if string(magic[:]) != "GGUF" {
		return nil, fmt.Errorf("magic %q, esperado GGUF", magic[:])
	}
	c := &CabecalhoGGUF{Escalares: map[string]any{}, Chaves: map[string]bool{}, TiposTensores: map[uint32]int{}}
	var err error
	if c.Versao, err = l.u32(); err != nil {
		return nil, err
	}
	if c.Versao != 3 {
		return c, fmt.Errorf("versão GGUF %d, esperada 3", c.Versao)
	}
	if c.NumTensores, err = l.u64(); err != nil {
		return nil, err
	}
	nkv, err := l.u64()
	if err != nil {
		return nil, err
	}
	if c.NumTensores > ggufMaxTensores || nkv > ggufMaxChaves {
		return nil, fmt.Errorf("cabeçalho com %d tensores e %d chaves, acima do teto", c.NumTensores, nkv)
	}
	for i := uint64(0); i < nkv; i++ {
		k, err := l.str()
		if err != nil {
			return nil, err
		}
		t, err := l.u32()
		if err != nil {
			return nil, err
		}
		v, err := l.valor(t)
		if err != nil {
			return nil, fmt.Errorf("chave %q: %w", k, err)
		}
		c.Chaves[k] = true
		if v != nil {
			c.Escalares[k] = v
		}
	}
	for i := uint64(0); i < c.NumTensores; i++ {
		if _, err := l.str(); err != nil {
			return nil, err
		}
		nd, err := l.u32()
		if err != nil {
			return nil, err
		}
		if nd > ggufMaxDimensoes {
			return nil, fmt.Errorf("tensor com %d dimensões", nd)
		}
		for d := uint32(0); d < nd; d++ {
			if _, err := l.u64(); err != nil {
				return nil, err
			}
		}
		tt, err := l.u32()
		if err != nil {
			return nil, err
		}
		if _, err := l.u64(); err != nil { // offset
			return nil, err
		}
		c.TiposTensores[tt]++
	}
	return c, nil
}

// ConferirBGEM3 aplica as regras do passo 6 da seção 13 ao cabeçalho.
func ConferirBGEM3(c *CabecalhoGGUF) []string {
	var problemas []string
	if c.Versao != 3 {
		problemas = append(problemas, fmt.Sprintf("versão %d, esperada 3", c.Versao))
	}
	if a, _ := c.Escalares["general.architecture"].(string); a != "bert" {
		problemas = append(problemas, fmt.Sprintf("general.architecture %q, esperada bert", a))
	}
	if n, ok := inteiro(c.Escalares["bert.embedding_length"]); !ok || n != 1024 {
		problemas = append(problemas, fmt.Sprintf("bert.embedding_length %v, esperado 1024", c.Escalares["bert.embedding_length"]))
	}
	if c.Chaves["tokenizer.chat_template"] {
		problemas = append(problemas, "tokenizer.chat_template presente")
	}
	for t, n := range c.TiposTensores {
		if t != 0 && t != 1 { // 0 = F32, 1 = F16
			problemas = append(problemas, fmt.Sprintf("%d tensor(es) do tipo ggml %d (só F32/F16 são aceitos)", n, t))
		}
	}
	return problemas
}

func inteiro(v any) (int64, bool) {
	switch x := v.(type) {
	case uint64:
		if x > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	case int64:
		return x, true
	}
	return 0, false
}
