package auditoria

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// O lock é texto, uma linha por artefato, para o conferir-lock funcionar em shell puro:
//
//	imagem  <nome:tag>@sha256:<digest>  <data>  <pasta-do-relatorio>
//	modelo  <nome:tag>  manifesto=sha256:<..>  blob=sha256:<..>  <data>  <pasta-do-relatorio>
type LinhaLock struct {
	Tipo     string
	Artefato string // nome:tag, a chave da linha
	Ref      string // imagem: nome:tag@sha256:..; modelo: igual ao artefato
	Campos   []string
}

func (l LinhaLock) String() string {
	return strings.Join(append([]string{l.Tipo, l.Ref}, l.Campos...), "  ")
}

func LerLock(caminho string) ([]LinhaLock, error) {
	f, err := os.Open(caminho)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var linhas []LinhaLock
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		t := strings.TrimSpace(sc.Text())
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		c := strings.Fields(t)
		if len(c) < 3 {
			return nil, fmt.Errorf("linha do lock inválida: %q", t)
		}
		art := c[1]
		if i := strings.Index(art, "@"); i >= 0 {
			art = art[:i]
		}
		linhas = append(linhas, LinhaLock{Tipo: c[0], Artefato: art, Ref: c[1], Campos: c[2:]})
	}
	return linhas, sc.Err()
}

func linhaDe(v *Veredito, pasta string) (LinhaLock, error) {
	switch v.Tipo {
	case "imagem":
		if !strings.HasPrefix(v.Digest, "sha256:") {
			return LinhaLock{}, fmt.Errorf("%s: digest %q não vem de RepoDigests", v.Artefato, v.Digest)
		}
		return LinhaLock{Tipo: "imagem", Artefato: v.Artefato, Ref: v.Artefato + "@" + v.Digest,
			Campos: []string{v.Data, pasta}}, nil
	case "modelo":
		return LinhaLock{Tipo: "modelo", Artefato: v.Artefato, Ref: v.Artefato,
			Campos: []string{"manifesto=" + v.Manifesto, "blob=" + v.Blob, v.Data, pasta}}, nil
	}
	return LinhaLock{}, fmt.Errorf("tipo de veredito %q", v.Tipo)
}

// Travar grava no lock os vereditos aprovados de um relatório e tira os reprovados.
// A pasta do relatório é a de um artefato (com veredito.json) ou a que contém várias.
func Travar(relatorio, lock string) (gravados, reprovados []string, err error) {
	var arquivos []string
	if _, e := os.Stat(filepath.Join(relatorio, "veredito.json")); e == nil {
		arquivos = []string{filepath.Join(relatorio, "veredito.json")}
	} else {
		arquivos, _ = filepath.Glob(filepath.Join(relatorio, "*", "veredito.json"))
	}
	if len(arquivos) == 0 {
		return nil, nil, fmt.Errorf("nenhum veredito.json em %s", relatorio)
	}
	linhas, err := LerLock(lock)
	if err != nil {
		return nil, nil, err
	}
	porArtefato := map[string]LinhaLock{}
	for _, l := range linhas {
		porArtefato[l.Artefato] = l
	}
	for _, a := range arquivos {
		v, err := LerVeredito(a)
		if err != nil {
			return nil, nil, err
		}
		if v.Tipo == "imagem" && Propria(v.Artefato) {
			continue // imagem própria: vai para o proprias.lock (TravarPropria), nunca para este
		}
		if !v.Aprovado {
			delete(porArtefato, v.Artefato)
			reprovados = append(reprovados, v.Artefato)
			continue
		}
		l, err := linhaDe(v, filepath.Dir(a))
		if err != nil {
			return nil, nil, err
		}
		porArtefato[v.Artefato] = l
		gravados = append(gravados, l.Ref)
	}
	var saida []string
	for _, l := range porArtefato {
		saida = append(saida, l.String())
	}
	sort.Strings(saida)
	conteudo := "# Escrito só por `make travar` (PLANO.md, seção 13). Não editar à mão.\n" + strings.Join(saida, "\n") + "\n"
	if err := os.WriteFile(lock, []byte(conteudo), 0o644); err != nil {
		return nil, nil, err
	}
	if len(reprovados) > 0 {
		return gravados, reprovados, fmt.Errorf("reprovados fora do lock: %s", strings.Join(reprovados, ", "))
	}
	return gravados, nil, nil
}

// Propria diz se o artefato é uma imagem construída aqui (gaiola:dev, gaiola-postgres:dev...).
func Propria(artefato string) bool {
	return strings.HasPrefix(artefato, "gaiola:") || strings.HasPrefix(artefato, "gaiola-")
}

// TravarPropria grava no proprias.lock o ID de uma imagem construída aqui, só se o veredito
// foi aprovado com a regra de produção. Linha: propria  <nome:tag>  <id sha256:..>  <data>  <pasta>.
// O make confere o ID local contra esta linha antes de subir qualquer container dela.
func TravarPropria(pasta, lock string) (string, error) {
	v, err := LerVeredito(filepath.Join(pasta, "veredito.json"))
	if err != nil {
		return "", err
	}
	switch {
	case v.Tipo != "imagem" || !Propria(v.Artefato):
		return "", fmt.Errorf("%s não é imagem própria", v.Artefato)
	case !v.Producao:
		return "", fmt.Errorf("%s: veredito sem a regra de produção", v.Artefato)
	case !v.Aprovado:
		return "", fmt.Errorf("%s REPROVADO: não entra no lock", v.Artefato)
	case !strings.HasPrefix(v.Digest, "sha256:"):
		return "", fmt.Errorf("%s: ID %q inválido", v.Artefato, v.Digest)
	}
	linhas, err := LerLock(lock)
	if err != nil {
		return "", err
	}
	nova := LinhaLock{Tipo: "propria", Artefato: v.Artefato, Ref: v.Artefato, Campos: []string{v.Digest, v.Data, pasta}}
	var saida []string
	for _, l := range linhas {
		if l.Artefato != v.Artefato {
			saida = append(saida, l.String())
		}
	}
	saida = append(saida, nova.String())
	sort.Strings(saida)
	conteudo := "# Escrito só pelo make (auditor travar-propria). Não editar à mão.\n" + strings.Join(saida, "\n") + "\n"
	return nova.String(), os.WriteFile(lock, []byte(conteudo), 0o644)
}
