package auditoria

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const tipoCamadaModelo = "application/vnd.ollama.image.model"

// Sha256Arquivo devolve "sha256:<hex>" do arquivo.
func Sha256Arquivo(caminho string) (string, error) {
	f, err := os.Open(caminho)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// CaminhoManifesto e CaminhoBlob seguem o layout do volume do Ollama (montado em /root/.ollama).
func CaminhoManifesto(volume, tag string) (string, error) {
	nome, versao, ok := strings.Cut(tag, ":")
	if !ok || nome == "" || versao == "" || strings.ContainsAny(tag, "/\\") || versao == "latest" {
		return "", fmt.Errorf("tag %q inválida: use nome:versão fixa, sem latest", tag)
	}
	return filepath.Join(volume, "models", "manifests", "registry.ollama.ai", "library", nome, versao), nil
}

func CaminhoBlob(volume, digest string) (string, error) {
	hexd, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(hexd) != 64 || strings.Trim(hexd, "0123456789abcdef") != "" {
		return "", fmt.Errorf("digest %q inválido", digest)
	}
	return filepath.Join(volume, "models", "blobs", "sha256-"+hexd), nil
}

// AuditarModelo faz o passo 6 da seção 13. A saída do ClamAV sobre o blob já deve estar em
// <saida>/clamav.codigo (o shell roda o clamscan antes).
func AuditarModelo(volume, tag, manifestoEsperado, blobEsperado, saida string, hoje time.Time) (*Veredito, error) {
	v := &Veredito{Tipo: "modelo", Artefato: tag, Producao: true, Data: hoje.Format("2006-01-02"),
		Bloqueios: []Bloqueio{}, ExcecoesAplicadas: []Excecao{}}
	bloqueia := func(det string) { v.Bloqueios = append(v.Bloqueios, Bloqueio{Tipo: "modelo", Detalhe: det}) }

	cm, err := CaminhoManifesto(volume, tag)
	if err != nil {
		return nil, err
	}
	local, err := os.ReadFile(cm)
	if err != nil {
		return nil, fmt.Errorf("manifesto: %w", err)
	}
	original, err := manifestoOriginal(volume, local, manifestoEsperado)
	if err != nil {
		bloqueia(err.Error())
	} else {
		v.Manifesto = manifestoEsperado
	}
	var orig, loc manifestoOllama
	if err := json.Unmarshal(local, &loc); err != nil {
		return nil, fmt.Errorf("manifesto local inválido: %w", err)
	}
	if original != nil {
		if err := json.Unmarshal(original, &orig); err != nil {
			return nil, fmt.Errorf("manifesto original inválido: %w", err)
		}
		if p := conferirLocal(orig, loc, manifestoEsperado); p != "" {
			bloqueia(p)
		}
	} else {
		orig = loc // sem o original, ainda confere o que der e acumula bloqueios
	}

	// Pesos: exatamente uma camada, a fixada.
	camada := ""
	for _, l := range orig.Layers {
		if l.MediaType == tipoCamadaModelo {
			if camada != "" {
				bloqueia("manifesto com mais de uma camada de pesos")
			}
			camada = l.Digest
		}
	}
	if camada != blobEsperado {
		bloqueia(fmt.Sprintf("camada de pesos %q, esperada %s", camada, blobEsperado))
	}
	// Todo blob citado pelo manifesto original (config, pesos, licença) tem de existir com o
	// sha256 e o tamanho declarados.
	for _, c := range append([]camadaOllama{orig.Config}, orig.Layers...) {
		caminho, err := CaminhoBlob(volume, c.Digest)
		if err != nil {
			bloqueia(err.Error())
			continue
		}
		d, err := Sha256Arquivo(caminho)
		if err != nil {
			bloqueia(fmt.Sprintf("blob %s ausente: %v", c.Digest, err))
			continue
		}
		if c.Digest == blobEsperado {
			v.Blob = d
		}
		if fi, _ := os.Stat(caminho); d != c.Digest || fi == nil || fi.Size() != c.Size {
			bloqueia(fmt.Sprintf("blob %s com sha256 %s ou tamanho diferente do declarado (%d)", c.Digest, d, c.Size))
		}
	}
	cb, err := CaminhoBlob(volume, blobEsperado)
	if err != nil {
		return nil, err
	}
	cab, err := LerCabecalhoGGUF(cb)
	if err != nil {
		bloqueia("GGUF: " + err.Error())
	} else {
		for _, p := range ConferirBGEM3(cab) {
			bloqueia("GGUF: " + p)
		}
	}
	switch LerCodigoClamAV(filepath.Join(saida, "clamav.codigo")) {
	case 0:
		v.Resumo.ClamAV = "limpo"
	case 1:
		v.Resumo.ClamAV = "infectado"
		v.Bloqueios = append(v.Bloqueios, Bloqueio{Tipo: "clamav", Detalhe: "malware encontrado (código 1)"})
	default:
		v.Resumo.ClamAV = "erro"
		v.Bloqueios = append(v.Bloqueios, Bloqueio{Tipo: "clamav", Detalhe: "clamscan com erro ou sem código"})
	}
	v.Aprovado = len(v.Bloqueios) == 0
	return v, nil
}

type camadaOllama struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

type manifestoOllama struct {
	Config camadaOllama   `json:"config"`
	Layers []camadaOllama `json:"layers"`
}

const tipoManifesto = "application/vnd.docker.distribution.manifest.v2+json"

// manifestoOriginal devolve os bytes do manifesto do registro, conferidos contra o digest fixado.
// Até certas versões o Ollama grava o manifesto do registro tal qual; a 0.40 grava um manifesto
// local com uma camada a mais apontando para o original, que fica guardado como blob.
func manifestoOriginal(volume string, local []byte, esperado string) ([]byte, error) {
	h := sha256.Sum256(local)
	if "sha256:"+hex.EncodeToString(h[:]) == esperado {
		return local, nil
	}
	caminho, err := CaminhoBlob(volume, esperado)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(caminho)
	if err != nil {
		return nil, fmt.Errorf("manifesto local difere de %s e o original não está nos blobs", esperado)
	}
	h = sha256.Sum256(b)
	if d := "sha256:" + hex.EncodeToString(h[:]); d != esperado {
		return nil, fmt.Errorf("manifesto original nos blobs com %s, esperado %s", d, esperado)
	}
	return b, nil
}

// conferirLocal exige que o manifesto local seja o original mais, no máximo, a camada que aponta
// para o próprio original. Qualquer outra diferença (camada nova, adapter, projector) reprova.
func conferirLocal(orig, loc manifestoOllama, esperado string) string {
	if loc.Config != orig.Config {
		return "config do manifesto local difere do original"
	}
	extra := len(loc.Layers) - len(orig.Layers)
	if extra < 0 || extra > 1 {
		return fmt.Sprintf("manifesto local com %d camadas, o original tem %d", len(loc.Layers), len(orig.Layers))
	}
	for i, c := range orig.Layers {
		if loc.Layers[i] != c {
			return fmt.Sprintf("camada %d do manifesto local difere do original", i)
		}
	}
	if extra == 1 {
		u := loc.Layers[len(loc.Layers)-1]
		if u.MediaType != tipoManifesto || u.Digest != esperado {
			return fmt.Sprintf("camada extra no manifesto local: %s %s", u.MediaType, u.Digest)
		}
	}
	return ""
}
