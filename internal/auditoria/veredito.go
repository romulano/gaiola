package auditoria

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type Resumo struct {
	Critical            int    `json:"critical"`
	High                int    `json:"high"`
	CriticalComCorrecao int    `json:"critical_com_correcao"`
	HighComCorrecao     int    `json:"high_com_correcao"`
	Segredos            int    `json:"segredos"`
	ClamAV              string `json:"clamav"`
	Setuid              int    `json:"setuid"`
	Cron                int    `json:"cron"`
	ExecutaveisOcultos  int    `json:"executaveis_ocultos"`
	UsuariosComShell    int    `json:"usuarios_com_shell"`
	ExcecoesDesprezadas int    `json:"excecoes_desprezadas"`
}

type Bloqueio struct {
	Tipo        string `json:"tipo"` // cve | segredo | heuristica | clamav | modelo
	ID          string `json:"id,omitempty"`
	Pacote      string `json:"pacote,omitempty"`
	Severidade  string `json:"severidade,omitempty"`
	CorrigidaEm string `json:"corrigida_em,omitempty"`
	Chave       string `json:"chave,omitempty"`
	Caminho     string `json:"caminho,omitempty"`
	Detalhe     string `json:"detalhe,omitempty"`
}

type Veredito struct {
	Tipo              string     `json:"tipo"` // imagem | modelo
	Artefato          string     `json:"artefato"`
	Digest            string     `json:"digest,omitempty"`
	Manifesto         string     `json:"manifesto,omitempty"`
	Blob              string     `json:"blob,omitempty"`
	Producao          bool       `json:"producao"`
	Data              string     `json:"data"`
	Aprovado          bool       `json:"aprovado"`
	Resumo            Resumo     `json:"resumo"`
	Bloqueios         []Bloqueio `json:"bloqueios"`
	ExcecoesAplicadas []Excecao  `json:"excecoes_aplicadas"`
}

// Heurísticas que reprovam sem exceção, e as que reprovam salvo exceção por caminho exato.
var (
	heuristicasSemExcecao = []string{"extracao", "ld-so-preload"}
	heuristicasComExcecao = []string{"executaveis-temporarios", "minerador-backdoor"}
	heuristicasEsperadas  = []string{"extracao", "setuid", "ld-so-preload", "cron",
		"executaveis-temporarios", "executaveis-ocultos", "minerador-backdoor", "usuarios-com-shell"}
)

type entradaVeredito struct {
	artefato  string
	producao  bool
	hoje      time.Time
	inspect   *Inspect
	trivy     *RelatorioTrivy
	clamav    int
	heur      map[string][]string
	excecoes  []Excecao
	semDigest bool   // imagem de build local (gaiola:dev), sem RepoDigests
	digest    string // digest fixado no Makefile; precisa estar no RepoDigests
}

// AvaliarPasta lê os arquivos de uma pasta de artefato e calcula o veredito.
func AvaliarPasta(pasta, artefato, digest string, producao bool, excecoesArq string, hoje time.Time) (*Veredito, error) {
	in := entradaVeredito{artefato: artefato, digest: digest, producao: producao, hoje: hoje}
	var err error
	if in.inspect, err = LerInspect(filepath.Join(pasta, "inspect.json")); err != nil {
		return nil, err
	}
	in.semDigest = len(in.inspect.RepoDigests) == 0
	if in.trivy, err = LerTrivy(filepath.Join(pasta, "trivy.json")); err != nil {
		return nil, err
	}
	in.clamav = LerCodigoClamAV(filepath.Join(pasta, "clamav.codigo"))
	if in.heur, err = LerHeuristicas(filepath.Join(pasta, "heuristicas.txt")); err != nil {
		return nil, err
	}
	if in.excecoes, err = LerExcecoes(excecoesArq); err != nil {
		return nil, err
	}
	return avaliar(in)
}

func avaliar(in entradaVeredito) (*Veredito, error) {
	v := &Veredito{Tipo: "imagem", Artefato: in.artefato, Producao: in.producao,
		Data: in.hoje.Format("2006-01-02"), Bloqueios: []Bloqueio{}, ExcecoesAplicadas: []Excecao{}}
	if in.semDigest {
		v.Digest = in.inspect.ID
	} else {
		d, err := DigestDe(in.inspect, in.artefato, in.digest)
		if err != nil {
			return nil, err
		}
		v.Digest = d
	}
	repo := Repositorio(in.artefato)
	validas := []Excecao{}
	for _, e := range in.excecoes {
		if e.Artefato != repo && e.Artefato != in.artefato {
			continue
		}
		if !e.Valida(in.hoje) {
			v.Resumo.ExcecoesDesprezadas++
			continue
		}
		validas = append(validas, e)
	}
	usadas := map[int]bool{}
	acha := func(f func(Excecao) bool) bool {
		for i, e := range validas {
			if f(e) {
				usadas[i] = true
				return true
			}
		}
		return false
	}

	// ClamAV: o código nunca é engolido.
	switch in.clamav {
	case 0:
		v.Resumo.ClamAV = "limpo"
	case 1:
		v.Resumo.ClamAV = "infectado"
		v.Bloqueios = append(v.Bloqueios, Bloqueio{Tipo: "clamav", Detalhe: "malware encontrado (código 1)"})
	default:
		v.Resumo.ClamAV = "erro"
		v.Bloqueios = append(v.Bloqueios, Bloqueio{Tipo: "clamav", Detalhe: fmt.Sprintf("clamscan com erro (código %d)", in.clamav)})
	}

	// Heurísticas: seção ausente é relatório incompleto e reprova.
	for _, k := range heuristicasEsperadas {
		if _, ok := in.heur[k]; !ok {
			v.Bloqueios = append(v.Bloqueios, Bloqueio{Tipo: "heuristica", Chave: k, Detalhe: "seção ausente em heuristicas.txt"})
		}
	}
	for _, k := range heuristicasSemExcecao {
		for _, l := range in.heur[k] {
			v.Bloqueios = append(v.Bloqueios, Bloqueio{Tipo: "heuristica", Chave: k, Caminho: l})
		}
	}
	for _, k := range heuristicasComExcecao {
		for _, l := range in.heur[k] {
			caminho := l
			if !acha(func(e Excecao) bool { return e.Tipo == "heuristica" && e.Chave == k && e.Caminho == caminho }) {
				v.Bloqueios = append(v.Bloqueios, Bloqueio{Tipo: "heuristica", Chave: k, Caminho: l})
			}
		}
	}
	v.Resumo.Setuid = len(in.heur["setuid"])
	v.Resumo.Cron = len(in.heur["cron"])
	v.Resumo.ExecutaveisOcultos = len(in.heur["executaveis-ocultos"])
	v.Resumo.UsuariosComShell = len(in.heur["usuarios-com-shell"])

	// Trivy: segredos e CVEs.
	vistos := map[string]bool{}
	for _, r := range in.trivy.Results {
		for _, s := range r.Secrets {
			v.Resumo.Segredos++
			alvo := "/" + strings.TrimPrefix(r.Target, "/")
			liberado := !in.producao && acha(func(e Excecao) bool {
				return e.Tipo == "segredo" && "/"+strings.TrimPrefix(e.Caminho, "/") == alvo
			})
			if !liberado {
				v.Bloqueios = append(v.Bloqueios, Bloqueio{Tipo: "segredo", ID: s.RuleID, Caminho: alvo,
					Severidade: s.Severity, Detalhe: s.Title})
			}
		}
		for _, x := range r.Vulnerabilities {
			chave := x.VulnerabilityID + "|" + x.PkgName + "|" + x.InstalledVersion
			if vistos[chave] {
				continue
			}
			vistos[chave] = true
			comCorrecao := strings.TrimSpace(x.FixedVersion) != ""
			switch x.Severity {
			case "CRITICAL":
				v.Resumo.Critical++
				if comCorrecao {
					v.Resumo.CriticalComCorrecao++
				}
			case "HIGH":
				v.Resumo.High++
				if comCorrecao {
					v.Resumo.HighComCorrecao++
				}
			default:
				continue
			}
			if !in.producao || !comCorrecao {
				continue
			}
			id, pac := x.VulnerabilityID, x.PkgName
			if acha(func(e Excecao) bool { return e.Tipo == "cve" && e.ID == id && (e.Pacote == "" || e.Pacote == pac) }) {
				continue
			}
			v.Bloqueios = append(v.Bloqueios, Bloqueio{Tipo: "cve", ID: id, Pacote: pac, Severidade: x.Severity,
				CorrigidaEm: x.FixedVersion, Caminho: r.Target})
		}
	}
	for i, e := range validas {
		if usadas[i] {
			v.ExcecoesAplicadas = append(v.ExcecoesAplicadas, e)
		}
	}
	sort.SliceStable(v.Bloqueios, func(i, j int) bool { return v.Bloqueios[i].Tipo < v.Bloqueios[j].Tipo })
	v.Aprovado = len(v.Bloqueios) == 0
	return v, nil
}

func GravarVeredito(pasta string, v *Veredito) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(pasta, "veredito.json"), append(b, '\n'), 0o644)
}

func LerVeredito(caminho string) (*Veredito, error) {
	b, err := os.ReadFile(caminho)
	if err != nil {
		return nil, err
	}
	var v Veredito
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("%s inválido: %w", caminho, err)
	}
	return &v, nil
}
