// Comando pgentrada: entrypoint da imagem gaiola-postgres (PLANO.md, seção 12). Substitui o
// docker-entrypoint.sh e o gosu da imagem oficial: já roda como usuário comum (sem troca de
// privilégio), inicializa o PGDATA na primeira subida e dá exec no postgres.
// Só biblioteca padrão.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

const bin = "/usr/lib/postgresql/17/bin"

var reNome = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

func main() {
	if err := rodar(); err != nil {
		fmt.Fprintln(os.Stderr, "pgentrada:", err)
		os.Exit(1)
	}
}

func env(k, padrao string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return padrao
}

func rodar() error {
	if os.Geteuid() == 0 {
		return fmt.Errorf("recuso rodar como root: use user: 1000:1000 no compose")
	}
	dados := env("PGDATA", "/var/lib/postgresql/data")
	usuario := env("POSTGRES_USER", "gaiola")
	banco := env("POSTGRES_DB", usuario)
	if !reNome.MatchString(usuario) || !reNome.MatchString(banco) {
		return fmt.Errorf("POSTGRES_USER/POSTGRES_DB fora de %s", reNome)
	}
	if _, err := os.Stat(filepath.Join(dados, "PG_VERSION")); os.IsNotExist(err) {
		if err := inicializar(dados, usuario, banco); err != nil {
			return err
		}
	}
	os.Unsetenv("POSTGRES_PASSWORD")
	args := []string{bin + "/postgres", "-D", dados, // argv[0] absoluto: o postgres se localiza por ele
		"-c", "listen_addresses=*",
		"-c", "unix_socket_directories=/tmp",
		"-c", "password_encryption=scram-sha-256"}
	args = append(args, os.Args[1:]...)
	return syscall.Exec(bin+"/postgres", args, os.Environ())
}

func inicializar(dados, usuario, banco string) error {
	senha := os.Getenv("POSTGRES_PASSWORD")
	if len(senha) < 16 {
		return fmt.Errorf("POSTGRES_PASSWORD ausente ou com menos de 16 caracteres")
	}
	if err := os.MkdirAll(dados, 0o700); err != nil {
		return err
	}
	if ents, _ := os.ReadDir(dados); len(ents) > 0 {
		return fmt.Errorf("%s não está vazio e não tem PG_VERSION: recuso inicializar por cima", dados)
	}
	pw, err := os.CreateTemp("", "pw")
	if err != nil {
		return err
	}
	defer os.Remove(pw.Name())
	pw.WriteString(senha + "\n")
	pw.Close()

	fmt.Fprintln(os.Stderr, "pgentrada: inicializando", dados)
	initdb := exec.Command(bin+"/initdb", "-D", dados, "-U", usuario, "--pwfile="+pw.Name(),
		"--auth-local=scram-sha-256", "--auth-host=scram-sha-256", "-E", "UTF8", "--locale=C.UTF-8")
	initdb.Stdout, initdb.Stderr = os.Stderr, os.Stderr
	if err := initdb.Run(); err != nil {
		return fmt.Errorf("initdb: %w", err)
	}
	// Só a rede interna do compose alcança o container; mesmo assim, senha obrigatória.
	hba, err := os.OpenFile(filepath.Join(dados, "pg_hba.conf"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	fmt.Fprintln(hba, "host all all 0.0.0.0/0 scram-sha-256\nhost all all ::/0 scram-sha-256")
	hba.Close()

	if banco != "postgres" {
		single := exec.Command(bin+"/postgres", "--single", "-D", dados, "-c", "unix_socket_directories=/tmp", "postgres")
		single.Stdin = strings.NewReader(fmt.Sprintf("CREATE DATABASE %q OWNER %q;\n", banco, usuario))
		single.Stdout, single.Stderr = os.Stderr, os.Stderr
		if err := single.Run(); err != nil {
			return fmt.Errorf("criar banco %s: %w", banco, err)
		}
	}
	return nil
}
