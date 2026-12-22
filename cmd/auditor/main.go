// Comando auditor: veredito de imagens e do modelo de terceiros e escrita do lock
// (PLANO.md, seção 13). Só biblioteca padrão; roda no container golang aprovado, sem rede.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"gaiola/internal/auditoria"
)

func uso() {
	fmt.Fprintln(os.Stderr, `uso:
  auditor veredito --artefato <nome:tag> [--digest sha256:..] [--producao] [--excecoes <arq>] <pasta-do-artefato>
  auditor modelo --saida <pasta> <volume-ollama> <tag> <digest-do-manifesto> <digest-do-blob>
  auditor travar --lock <arq> <pasta-do-relatorio>
  auditor travar-propria --lock <arq> <pasta-do-artefato>   (imagem construída aqui, regra de produção)
  auditor sha256 <arquivo>
  auditor lock-modelo --lock <arq> <tag>          (imprime o blob= aprovado do modelo)`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		uso()
	}
	hoje := time.Now()
	switch os.Args[1] {
	case "veredito":
		fs := flag.NewFlagSet("veredito", flag.ExitOnError)
		artefato := fs.String("artefato", "", "nome:tag da imagem")
		digest := fs.String("digest", "", "sha256:... fixado; precisa estar no RepoDigests")
		producao := fs.Bool("producao", false, "a imagem vai para produção")
		excecoes := fs.String("excecoes", "auditoria/excecoes.json", "arquivo de exceções")
		fs.Parse(os.Args[2:])
		if *artefato == "" || fs.NArg() != 1 {
			uso()
		}
		v, err := auditoria.AvaliarPasta(fs.Arg(0), *artefato, *digest, *producao, *excecoes, hoje)
		sair(err)
		sair(auditoria.GravarVeredito(fs.Arg(0), v))
		relatar(v)
	case "modelo":
		fs := flag.NewFlagSet("modelo", flag.ExitOnError)
		saida := fs.String("saida", "", "pasta do relatório do modelo")
		fs.Parse(os.Args[2:])
		if *saida == "" || fs.NArg() != 4 {
			uso()
		}
		v, err := auditoria.AuditarModelo(fs.Arg(0), fs.Arg(1), fs.Arg(2), fs.Arg(3), *saida, hoje)
		sair(err)
		sair(auditoria.GravarVeredito(*saida, v))
		relatar(v)
	case "travar":
		fs := flag.NewFlagSet("travar", flag.ExitOnError)
		lock := fs.String("lock", "auditoria/aprovadas.lock", "arquivo de lock")
		fs.Parse(os.Args[2:])
		if fs.NArg() != 1 {
			uso()
		}
		gravados, _, err := auditoria.Travar(fs.Arg(0), *lock)
		for _, g := range gravados {
			fmt.Println("travado:", g)
		}
		sair(err)
	case "travar-propria":
		fs := flag.NewFlagSet("travar-propria", flag.ExitOnError)
		lock := fs.String("lock", "auditoria/proprias.lock", "arquivo de lock")
		fs.Parse(os.Args[2:])
		if fs.NArg() != 1 {
			uso()
		}
		l, err := auditoria.TravarPropria(fs.Arg(0), *lock)
		sair(err)
		fmt.Println("travado:", l)
	case "sha256":
		if len(os.Args) != 3 {
			uso()
		}
		d, err := auditoria.Sha256Arquivo(os.Args[2])
		sair(err)
		fmt.Println(d)
	case "lock-modelo":
		fs := flag.NewFlagSet("lock-modelo", flag.ExitOnError)
		lock := fs.String("lock", "auditoria/aprovadas.lock", "arquivo de lock")
		fs.Parse(os.Args[2:])
		if fs.NArg() != 1 {
			uso()
		}
		linhas, err := auditoria.LerLock(*lock)
		sair(err)
		for _, l := range linhas {
			if l.Tipo == "modelo" && l.Artefato == fs.Arg(0) {
				for _, c := range l.Campos {
					if b, ok := strings.CutPrefix(c, "blob="); ok {
						fmt.Println(b)
						return
					}
				}
			}
		}
		sair(fmt.Errorf("modelo %s fora do lock", fs.Arg(0)))
	default:
		uso()
	}
}

func relatar(v *auditoria.Veredito) {
	estado := "APROVADO"
	if !v.Aprovado {
		estado = "REPROVADO"
	}
	fmt.Printf("%s  %s  %s\n", estado, v.Artefato, v.Digest+v.Blob)
	for _, b := range v.Bloqueios {
		fmt.Printf("  bloqueio: %s %s %s %s %s\n", b.Tipo, b.ID, b.Pacote, b.Chave, strings.TrimSpace(b.Caminho+" "+b.Detalhe))
	}
	if !v.Aprovado {
		os.Exit(1)
	}
}

func sair(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "auditor:", err)
		os.Exit(1)
	}
}
