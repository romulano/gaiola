package auditoria

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var hoje = time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)

const digestPg = "sha256:b513c48566e4777cd3370451400000c78eda6a08131d68f4c31d4a76f27bd8fd"

const heurLimpas = "## extracao\n## setuid\n-rwsr-xr-x usr/bin/su\n## ld-so-preload\n## cron\n## executaveis-temporarios\n" +
	"## executaveis-ocultos\n## minerador-backdoor\n## usuarios-com-shell\nroot:x:0:0:root:/root:/bin/bash\n"

type pasta struct {
	trivy, heur, clamav string
	excecoes            []Excecao
}

func montar(t *testing.T, p pasta) (string, string) {
	t.Helper()
	d := t.TempDir()
	esc := func(n, c string) {
		if err := os.WriteFile(filepath.Join(d, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	esc("inspect.json", `[{"Id":"sha256:aaa","RepoTags":["pgvector/pgvector:0.8.7-pg17"],"RepoDigests":["pgvector/pgvector@`+digestPg+`"]}]`)
	if p.trivy == "" {
		p.trivy = `{"Results":[]}`
	}
	esc("trivy.json", p.trivy)
	if p.heur == "" {
		p.heur = heurLimpas
	}
	esc("heuristicas.txt", p.heur)
	if p.clamav != "-" {
		if p.clamav == "" {
			p.clamav = "0"
		}
		esc("clamav.codigo", p.clamav+"\n")
	}
	exc := filepath.Join(d, "excecoes.json")
	b, _ := json.Marshal(p.excecoes)
	if p.excecoes == nil {
		b = []byte("[]")
	}
	esc("excecoes.json", string(b))
	return d, exc
}

func avaliarT(t *testing.T, p pasta, producao bool) *Veredito {
	t.Helper()
	d, exc := montar(t, p)
	v, err := AvaliarPasta(d, "pgvector/pgvector:0.8.7-pg17", digestPg, producao, exc, hoje)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

const trivyHighCorrigivel = `{"Results":[{"Target":"img (debian)","Class":"os-pkgs","Vulnerabilities":[
 {"VulnerabilityID":"CVE-2026-1","PkgName":"libxml2","InstalledVersion":"1","FixedVersion":"2","Severity":"HIGH"},
 {"VulnerabilityID":"CVE-2026-2","PkgName":"zlib","InstalledVersion":"1","FixedVersion":"","Severity":"CRITICAL"},
 {"VulnerabilityID":"CVE-2026-3","PkgName":"curl","InstalledVersion":"1","FixedVersion":"9","Severity":"MEDIUM"}]}]}`

func TestCVECorrigivelReprovaSoEmProducao(t *testing.T) {
	v := avaliarT(t, pasta{trivy: trivyHighCorrigivel}, true)
	if v.Aprovado || len(v.Bloqueios) != 1 || v.Bloqueios[0].ID != "CVE-2026-1" {
		t.Fatalf("produção: %+v", v)
	}
	if v.Resumo.High != 1 || v.Resumo.HighComCorrecao != 1 || v.Resumo.Critical != 1 || v.Resumo.CriticalComCorrecao != 0 {
		t.Fatalf("resumo: %+v", v.Resumo)
	}
	if b := avaliarT(t, pasta{trivy: trivyHighCorrigivel}, false); !b.Aprovado {
		t.Fatalf("build deveria aprovar: %+v", b.Bloqueios)
	}
}

func TestExcecaoValidaLiberaVencidaNao(t *testing.T) {
	ok := Excecao{Artefato: "pgvector/pgvector", Tipo: "cve", ID: "CVE-2026-1", Pacote: "libxml2",
		Justificativa: "não alcançável", RevisarEm: "2027-01-01"}
	v := avaliarT(t, pasta{trivy: trivyHighCorrigivel, excecoes: []Excecao{ok}}, true)
	if !v.Aprovado || len(v.ExcecoesAplicadas) != 1 {
		t.Fatalf("exceção válida deveria liberar: %+v", v)
	}
	vencida := ok
	vencida.RevisarEm = "2026-12-21"
	semJust := ok
	semJust.Justificativa = " "
	outroArt := ok
	outroArt.Artefato = "ollama/ollama"
	for _, e := range []Excecao{vencida, semJust, outroArt} {
		if v := avaliarT(t, pasta{trivy: trivyHighCorrigivel, excecoes: []Excecao{e}}, true); v.Aprovado {
			t.Fatalf("exceção %+v não deveria liberar", e)
		}
	}
}

func TestClamAV(t *testing.T) {
	for _, c := range []string{"1", "2", "-", "lixo"} {
		if v := avaliarT(t, pasta{clamav: c}, false); v.Aprovado {
			t.Fatalf("clamav %q deveria reprovar", c)
		}
	}
	if v := avaliarT(t, pasta{clamav: "0"}, true); !v.Aprovado || v.Resumo.ClamAV != "limpo" {
		t.Fatalf("limpo: %+v", v)
	}
}

func TestHeuristicas(t *testing.T) {
	preload := strings.Replace(heurLimpas, "## ld-so-preload\n", "## ld-so-preload\n/lib/x.so\n", 1)
	extr := strings.Replace(heurLimpas, "## extracao\n", "## extracao\ntar: erro\n", 1)
	semSecao := strings.Replace(heurLimpas, "## cron\n", "", 1)
	miner := strings.Replace(heurLimpas, "## minerador-backdoor\n", "## minerador-backdoor\n./opt/x/run.sh\n", 1)
	for nome, h := range map[string]string{"preload": preload, "extracao": extr, "sem seção": semSecao, "minerador": miner} {
		if v := avaliarT(t, pasta{heur: h}, false); v.Aprovado {
			t.Fatalf("%s deveria reprovar", nome)
		}
	}
	exc := Excecao{Artefato: "pgvector/pgvector", Tipo: "heuristica", Chave: "minerador-backdoor",
		Caminho: "./opt/x/run.sh", Justificativa: "falso positivo revisado", RevisarEm: "2027-01-01"}
	if v := avaliarT(t, pasta{heur: miner, excecoes: []Excecao{exc}}, false); !v.Aprovado {
		t.Fatalf("exceção por caminho deveria liberar: %+v", v.Bloqueios)
	}
	excPreload := exc
	excPreload.Chave, excPreload.Caminho = "ld-so-preload", "/lib/x.so"
	if v := avaliarT(t, pasta{heur: preload, excecoes: []Excecao{excPreload}}, false); v.Aprovado {
		t.Fatal("ld-so-preload não aceita exceção")
	}
	if v := avaliarT(t, pasta{}, false); v.Resumo.Setuid != 1 || v.Resumo.UsuariosComShell != 1 {
		t.Fatalf("resumo: %+v", v.Resumo)
	}
}

const trivySegredo = `{"Results":[{"Target":"/usr/local/go/src/crypto/tls/testdata/k.pem","Class":"secret",
 "Secrets":[{"RuleID":"private-key","Severity":"HIGH","Title":"Asymmetric Private Key"}]}]}`

func TestSegredo(t *testing.T) {
	exc := Excecao{Artefato: "pgvector/pgvector", Tipo: "segredo", Caminho: "/usr/local/go/src/crypto/tls/testdata/k.pem",
		Justificativa: "chave de teste", RevisarEm: "2027-01-01"}
	if v := avaliarT(t, pasta{trivy: trivySegredo}, false); v.Aprovado {
		t.Fatal("segredo sem exceção deveria reprovar")
	}
	if v := avaliarT(t, pasta{trivy: trivySegredo, excecoes: []Excecao{exc}}, false); !v.Aprovado {
		t.Fatalf("segredo com exceção em build deveria aprovar: %+v", v.Bloqueios)
	}
	if v := avaliarT(t, pasta{trivy: trivySegredo, excecoes: []Excecao{exc}}, true); v.Aprovado {
		t.Fatal("segredo em produção não aceita exceção")
	}
}

func TestDigestPrecisaEstarNoRepoDigests(t *testing.T) {
	d, exc := montar(t, pasta{})
	if _, err := AvaliarPasta(d, "pgvector/pgvector:0.8.7-pg17", "sha256:"+strings.Repeat("0", 64), true, exc, hoje); err == nil {
		t.Fatal("digest fora do RepoDigests deveria falhar")
	}
}

func TestRepositorio(t *testing.T) {
	casos := map[string]string{
		"golang:1.27-bookworm@sha256:x":         "golang",
		"docker.io/library/alpine:3.23":         "alpine",
		"ghcr.io/sigstore/cosign/cosign:v3.1.7": "ghcr.io/sigstore/cosign/cosign",
		"localhost:5000/x/y:1":                  "localhost:5000/x/y",
		"pgvector/pgvector":                     "pgvector/pgvector",
	}
	for in, quer := range casos {
		if r := Repositorio(in); r != quer {
			t.Errorf("Repositorio(%q) = %q, quer %q", in, r, quer)
		}
	}
}

func TestTravar(t *testing.T) {
	rel := t.TempDir()
	lock := filepath.Join(t.TempDir(), "aprovadas.lock")
	os.WriteFile(lock, []byte("imagem  ollama/ollama:0.40.25@sha256:velho  2026-11-01  x\n"), 0o644)
	grava := func(n string, v Veredito) {
		os.MkdirAll(filepath.Join(rel, n), 0o755)
		if err := GravarVeredito(filepath.Join(rel, n), &v); err != nil {
			t.Fatal(err)
		}
	}
	grava("pg", Veredito{Tipo: "imagem", Artefato: "pgvector/pgvector:0.8.7-pg17", Digest: digestPg, Data: "2026-12-22", Aprovado: true})
	grava("ol", Veredito{Tipo: "imagem", Artefato: "ollama/ollama:0.40.25", Digest: "sha256:novo", Data: "2026-12-22", Aprovado: false})
	_, rep, err := Travar(rel, lock)
	if err == nil || len(rep) != 1 {
		t.Fatalf("travar deveria acusar o reprovado: %v %v", rep, err)
	}
	b, _ := os.ReadFile(lock)
	if strings.Contains(string(b), "ollama") || !strings.Contains(string(b), "pgvector/pgvector:0.8.7-pg17@"+digestPg) {
		t.Fatalf("lock errado:\n%s", b)
	}
	linhas, err := LerLock(lock)
	if err != nil || len(linhas) != 1 || linhas[0].Artefato != "pgvector/pgvector:0.8.7-pg17" {
		t.Fatalf("LerLock: %+v %v", linhas, err)
	}
}

func TestTravarPropria(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "proprias.lock")
	pasta := func(v Veredito) string {
		d := t.TempDir()
		if err := GravarVeredito(d, &v); err != nil {
			t.Fatal(err)
		}
		return d
	}
	ok := Veredito{Tipo: "imagem", Artefato: "gaiola-postgres:dev", Digest: "sha256:aaa", Producao: true, Aprovado: true, Data: "2026-12-22"}
	if _, err := TravarPropria(pasta(ok), lock); err != nil {
		t.Fatal(err)
	}
	ruins := []Veredito{
		{Tipo: "imagem", Artefato: "gaiola-ollama:dev", Digest: "sha256:b", Producao: true, Aprovado: false},
		{Tipo: "imagem", Artefato: "gaiola-ollama:dev", Digest: "sha256:b", Producao: false, Aprovado: true},
		{Tipo: "imagem", Artefato: "ollama/ollama:0.40.25", Digest: "sha256:b", Producao: true, Aprovado: true},
	}
	for _, v := range ruins {
		if _, err := TravarPropria(pasta(v), lock); err == nil {
			t.Errorf("deveria recusar %+v", v)
		}
	}
	novo := ok
	novo.Digest = "sha256:bbb"
	TravarPropria(pasta(novo), lock)
	linhas, _ := LerLock(lock)
	if len(linhas) != 1 || linhas[0].Campos[0] != "sha256:bbb" {
		t.Fatalf("lock próprio: %+v", linhas)
	}
	// imagem própria nunca vai para o lock de terceiros
	rel := t.TempDir()
	os.MkdirAll(filepath.Join(rel, "g"), 0o755)
	GravarVeredito(filepath.Join(rel, "g"), &ok)
	terceiros := filepath.Join(t.TempDir(), "aprovadas.lock")
	Travar(rel, terceiros)
	if b, _ := os.ReadFile(terceiros); strings.Contains(string(b), "gaiola-") {
		t.Fatalf("imagem própria no lock de terceiros:\n%s", b)
	}
}

// --- GGUF sintético ---

type gg struct{ bytes.Buffer }

func (g *gg) u32(v uint32) { binary.Write(&g.Buffer, binary.LittleEndian, v) }
func (g *gg) u64(v uint64) { binary.Write(&g.Buffer, binary.LittleEndian, v) }
func (g *gg) str(s string) { g.u64(uint64(len(s))); g.WriteString(s) }

type opGGUF struct {
	magic           string
	versao          uint32
	arq             string
	emb             uint32
	tipoTensor      uint32
	chatTemplate    bool
	itensTokens     int
	stringGrande    int
	itensArrayExtra uint64
}

func gerarGGUF(o opGGUF) []byte {
	g := &gg{}
	g.WriteString(o.magic)
	g.u32(o.versao)
	g.u64(2) // tensores
	n := uint64(4)
	if o.chatTemplate {
		n++
	}
	if o.stringGrande > 0 {
		n++
	}
	if o.itensArrayExtra > 0 {
		n++
	}
	g.u64(n)
	g.str("general.architecture")
	g.u32(ggufString)
	g.str(o.arq)
	g.str("bert.embedding_length")
	g.u32(ggufUint32)
	g.u32(o.emb)
	g.str("tokenizer.ggml.tokens")
	g.u32(ggufArray)
	g.u32(ggufString)
	g.u64(uint64(o.itensTokens))
	for i := 0; i < o.itensTokens; i++ {
		g.str("tok")
	}
	g.str("tokenizer.ggml.precompiled_charsmap")
	g.u32(ggufArray)
	g.u32(ggufUint8)
	g.u64(237539)
	g.Write(make([]byte, 237539))
	if o.chatTemplate {
		g.str("tokenizer.chat_template")
		g.u32(ggufString)
		g.str("{{ x }}")
	}
	if o.stringGrande > 0 {
		g.str("general.description")
		g.u32(ggufString)
		g.str(strings.Repeat("a", o.stringGrande))
	}
	if o.itensArrayExtra > 0 {
		g.str("x.array")
		g.u32(ggufArray)
		g.u32(ggufUint8)
		g.u64(o.itensArrayExtra) // o teto recusa antes de tentar ler
	}
	for i := 0; i < 2; i++ {
		g.str("t")
		g.u32(1)
		g.u64(1024)
		tt := uint32(i) // F32 e F16
		if i == 1 && o.tipoTensor != 0 {
			tt = o.tipoTensor
		}
		g.u32(tt)
		g.u64(0)
	}
	return g.Bytes()
}

func bom() opGGUF {
	return opGGUF{magic: "GGUF", versao: 3, arq: "bert", emb: 1024, itensTokens: 250002}
}

func TestGGUFValidoComTamanhosReais(t *testing.T) {
	c, err := lerCabecalhoGGUF(bytes.NewReader(gerarGGUF(bom())))
	if err != nil {
		t.Fatal(err)
	}
	if p := ConferirBGEM3(c); len(p) != 0 {
		t.Fatalf("problemas inesperados: %v", p)
	}
}

func TestGGUFReprova(t *testing.T) {
	casos := map[string]func(*opGGUF){
		"magic":         func(o *opGGUF) { o.magic = "GGML" },
		"versão":        func(o *opGGUF) { o.versao = 2 },
		"arquitetura":   func(o *opGGUF) { o.arq = "llama" },
		"dimensão":      func(o *opGGUF) { o.emb = 768 },
		"quantizado":    func(o *opGGUF) { o.tipoTensor = 2 },
		"chat_template": func(o *opGGUF) { o.chatTemplate = true },
		"string teto":   func(o *opGGUF) { o.stringGrande = ggufMaxString + 1 },
		"array teto":    func(o *opGGUF) { o.itensArrayExtra = ggufMaxItensArray + 1 },
	}
	for nome, muda := range casos {
		o := bom()
		o.itensTokens = 3
		muda(&o)
		c, err := lerCabecalhoGGUF(bytes.NewReader(gerarGGUF(o)))
		if err == nil && len(ConferirBGEM3(c)) == 0 {
			t.Errorf("%s: deveria reprovar", nome)
		}
	}
}

func TestAuditarModelo(t *testing.T) {
	vol := t.TempDir()
	saida := t.TempDir()
	os.MkdirAll(filepath.Join(vol, "models", "blobs"), 0o755)
	grava := func(b []byte) (string, int) {
		h := sha256.Sum256(b)
		os.WriteFile(filepath.Join(vol, "models", "blobs", "sha256-"+hex.EncodeToString(h[:])), b, 0o644)
		return "sha256:" + hex.EncodeToString(h[:]), len(b)
	}
	dblob, nblob := grava(gerarGGUF(opGGUF{magic: "GGUF", versao: 3, arq: "bert", emb: 1024, itensTokens: 3}))
	dcfg, ncfg := grava([]byte(`{"model_format":"gguf"}`))
	dlic, nlic := grava([]byte("MIT"))
	camada := func(tipo, d string, n int) string {
		return fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":%d}`, tipo, d, n)
	}
	cfg := camada("application/vnd.docker.container.image.v1+json", dcfg, ncfg)
	pesos := camada("application/vnd.ollama.image.model", dblob, nblob)
	lic := camada("application/vnd.ollama.image.license", dlic, nlic)
	original := `{"schemaVersion":2,"config":` + cfg + `,"layers":[` + pesos + "," + lic + `]}`
	dman, nman := grava([]byte(original)) // o Ollama 0.40 guarda o original como blob
	md := filepath.Join(vol, "models", "manifests", "registry.ollama.ai", "library", "bge-m3")
	os.MkdirAll(md, 0o755)
	local := func(m string) { os.WriteFile(filepath.Join(md, "567m"), []byte(m), 0o644) }
	os.WriteFile(filepath.Join(saida, "clamav.codigo"), []byte("0"), 0o644)
	audita := func() *Veredito {
		v, err := AuditarModelo(vol, "bge-m3:567m", dman, dblob, saida, hoje)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	local(original) // Ollama antigo: manifesto local = registro
	if v := audita(); !v.Aprovado {
		t.Fatalf("manifesto igual ao registro deveria aprovar: %+v", v.Bloqueios)
	}
	autoref := camada(tipoManifesto, dman, nman)
	local(`{"schemaVersion":2,"config":` + cfg + `,"layers":[` + pesos + "," + lic + "," + autoref + `]}`)
	if v := audita(); !v.Aprovado || v.Manifesto != dman || v.Blob != dblob {
		t.Fatalf("formato local do Ollama 0.40 deveria aprovar: %+v", v)
	}

	dadp, nadp := grava([]byte("adapter malicioso"))
	local(`{"schemaVersion":2,"config":` + cfg + `,"layers":[` + pesos + "," + lic + "," + camada("application/vnd.ollama.image.adapter", dadp, nadp) + `]}`)
	if v := audita(); v.Aprovado {
		t.Fatal("camada injetada no manifesto local deveria reprovar")
	}
	local(`{"schemaVersion":2,"config":` + cfg + `,"layers":[` + pesos + `]}`)
	if v := audita(); v.Aprovado {
		t.Fatal("manifesto local sem a licença deveria reprovar")
	}

	local(`{"schemaVersion":2,"config":` + cfg + `,"layers":[` + pesos + "," + lic + "," + autoref + `]}`)
	if v, _ := AuditarModelo(vol, "bge-m3:567m", "sha256:"+strings.Repeat("1", 64), dblob, saida, hoje); v.Aprovado {
		t.Fatal("manifesto fixado diferente deveria reprovar")
	}
	os.WriteFile(filepath.Join(vol, "models", "blobs", "sha256-"+strings.TrimPrefix(dcfg, "sha256:")), []byte(`{"adulterado":1}`), 0o644)
	if v := audita(); v.Aprovado {
		t.Fatal("blob de config adulterado deveria reprovar")
	}
	os.WriteFile(filepath.Join(vol, "models", "blobs", "sha256-"+strings.TrimPrefix(dcfg, "sha256:")), []byte(`{"model_format":"gguf"}`), 0o644)
	os.WriteFile(filepath.Join(vol, "models", "blobs", "sha256-"+strings.TrimPrefix(dman, "sha256:")), []byte(original+" "), 0o644)
	if v := audita(); v.Aprovado {
		t.Fatal("manifesto original adulterado nos blobs deveria reprovar")
	}
	os.WriteFile(filepath.Join(vol, "models", "blobs", "sha256-"+strings.TrimPrefix(dman, "sha256:")), []byte(original), 0o644)
	if v := audita(); !v.Aprovado {
		t.Fatalf("restaurado deveria aprovar: %+v", v.Bloqueios)
	}
	os.WriteFile(filepath.Join(saida, "clamav.codigo"), []byte("1"), 0o644)
	if v := audita(); v.Aprovado {
		t.Fatal("clamav 1 deveria reprovar")
	}
	if _, err := AuditarModelo(vol, "bge-m3:latest", dman, dblob, saida, hoje); err == nil {
		t.Fatal("tag latest deveria ser recusada")
	}
}
