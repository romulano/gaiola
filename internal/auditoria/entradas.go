// Package auditoria decide se uma imagem ou modelo de terceiros pode rodar (PLANO.md, seção 13).
// Só usa a biblioteca padrão: compila sem rede no arranque da auditoria.
package auditoria

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// RelatorioTrivy é o subconjunto do JSON do Trivy que o veredito usa.
type RelatorioTrivy struct {
	Results []struct {
		Target          string `json:"Target"`
		Class           string `json:"Class"`
		Type            string `json:"Type"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
		} `json:"Vulnerabilities"`
		Secrets []struct {
			RuleID    string `json:"RuleID"`
			Category  string `json:"Category"`
			Severity  string `json:"Severity"`
			Title     string `json:"Title"`
			StartLine int    `json:"StartLine"`
		} `json:"Secrets"`
	} `json:"Results"`
}

func LerTrivy(caminho string) (*RelatorioTrivy, error) {
	b, err := os.ReadFile(caminho)
	if err != nil {
		return nil, err
	}
	var r RelatorioTrivy
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("trivy.json inválido: %w", err)
	}
	return &r, nil
}

// LerHeuristicas lê heuristicas.txt: uma seção "## <chave>" por heurística, um achado por linha.
func LerHeuristicas(caminho string) (map[string][]string, error) {
	f, err := os.Open(caminho)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	secoes := map[string][]string{}
	atual := ""
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		linha := strings.TrimRight(sc.Text(), "\r")
		if strings.HasPrefix(linha, "## ") {
			atual = strings.TrimSpace(strings.TrimPrefix(linha, "## "))
			if _, ok := secoes[atual]; !ok {
				secoes[atual] = nil
			}
			continue
		}
		if strings.TrimSpace(linha) == "" {
			continue
		}
		if atual == "" {
			return nil, fmt.Errorf("heuristicas.txt: achado fora de seção: %q", linha)
		}
		secoes[atual] = append(secoes[atual], linha)
	}
	return secoes, sc.Err()
}

// LerCodigoClamAV lê clamav.codigo: o código de saída do clamscan (0 limpo, 1 malware, 2 erro).
// Arquivo ausente ou ilegível conta como erro: o código nunca é presumido.
func LerCodigoClamAV(caminho string) int {
	b, err := os.ReadFile(caminho)
	if err != nil {
		return 2
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n < 0 {
		return 2
	}
	return n
}

// Excecao libera um achado específico, com justificativa e data de revisão.
type Excecao struct {
	Artefato      string `json:"artefato"`
	Tipo          string `json:"tipo"` // cve | segredo | heuristica
	ID            string `json:"id,omitempty"`
	Pacote        string `json:"pacote,omitempty"`
	Chave         string `json:"chave,omitempty"`
	Caminho       string `json:"caminho,omitempty"`
	Justificativa string `json:"justificativa"`
	RevisarEm     string `json:"revisar_em"`
}

// Valida diz se a exceção vale na data dada; sem justificativa, sem data ou vencida, não vale.
func (e Excecao) Valida(hoje time.Time) bool {
	if strings.TrimSpace(e.Justificativa) == "" || e.RevisarEm == "" {
		return false
	}
	d, err := time.Parse("2006-01-02", e.RevisarEm)
	if err != nil {
		return false
	}
	h := time.Date(hoje.Year(), hoje.Month(), hoje.Day(), 0, 0, 0, 0, time.UTC)
	return !d.Before(h)
}

func LerExcecoes(caminho string) ([]Excecao, error) {
	b, err := os.ReadFile(caminho)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	var ex []Excecao
	if err := dec.Decode(&ex); err != nil {
		return nil, fmt.Errorf("excecoes.json inválido: %w", err)
	}
	for i, e := range ex {
		switch e.Tipo {
		case "cve", "segredo", "heuristica":
		default:
			return nil, fmt.Errorf("excecoes.json: item %d com tipo %q", i, e.Tipo)
		}
	}
	return ex, nil
}

// Inspect é o subconjunto do `docker inspect` usado para o digest.
type Inspect struct {
	ID          string   `json:"Id"`
	RepoTags    []string `json:"RepoTags"`
	RepoDigests []string `json:"RepoDigests"`
}

func LerInspect(caminho string) (*Inspect, error) {
	b, err := os.ReadFile(caminho)
	if err != nil {
		return nil, err
	}
	var lista []Inspect
	if err := json.Unmarshal(b, &lista); err != nil || len(lista) == 0 {
		return nil, fmt.Errorf("inspect.json inválido")
	}
	return &lista[0], nil
}

// Repositorio tira a tag e o digest de uma referência: "golang:1.27@sha256:x" → "golang".
func Repositorio(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	barra := strings.LastIndex(ref, "/")
	if i := strings.LastIndex(ref, ":"); i > barra {
		ref = ref[:i]
	}
	return normalizarRepo(ref)
}

func normalizarRepo(r string) string {
	r = strings.TrimPrefix(r, "docker.io/")
	r = strings.TrimPrefix(r, "index.docker.io/")
	r = strings.TrimPrefix(r, "library/")
	return r
}

// DigestDe devolve o "sha256:..." do RepoDigests que corresponde ao repositório do artefato.
// Com esperado != "", exige que esse digest esteja no RepoDigests (o que foi de fato baixado).
func DigestDe(in *Inspect, artefato, esperado string) (string, error) {
	repo := Repositorio(artefato)
	var achados []string
	for _, rd := range in.RepoDigests {
		i := strings.Index(rd, "@")
		if i < 0 {
			continue
		}
		if normalizarRepo(rd[:i]) == repo {
			achados = append(achados, rd[i+1:])
		}
	}
	if esperado != "" {
		for _, d := range achados {
			if d == esperado {
				return d, nil
			}
		}
		return "", fmt.Errorf("digest %s de %s não está no RepoDigests %v", esperado, repo, achados)
	}
	if len(achados) == 1 {
		return achados[0], nil
	}
	return "", fmt.Errorf("RepoDigests de %s: %d candidatos, passe --digest", repo, len(achados))
}
