package remote

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestRailpackLock(t *testing.T) {
	dir := t.TempDir()
	command := func(setup, script string) *exec.Cmd {
		cmd := exec.Command("bash", "-c", "exec 3>&1; "+setup+"; "+strings.ReplaceAll(RailpackLocked(script), "/root/.docker/buildx/", "./"))
		cmd.Dir = dir
		return cmd
	}
	const fake = "docker(){ echo -n \"$2 \" >&3; }; flock(){ return 0; }"
	for _, tc := range []struct {
		setup, script, output string
		code                  int
	}{
		{"flock(){ return 73; }", "echo built", "", 73},
		{fake, "(exit 42)", "stop ", 42},
		{fake + `; flock(){ [[ $1 != -n ]]; }`, "printf built", "built", 0},
		{fake + `; docker(){ echo -n "$2 " >&3; return 1; }`, RailpackPrune, "inspect stop ", 0},
		{fake, RailpackPrune, "inspect inspect prune stop ", 0},
	} {
		cmd := command(tc.setup, tc.script)
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.code || string(out) != tc.output {
			t.Error(tc.script, string(out), err)
		}
	}
	t.Run("bootstrap", func(t *testing.T) {
		setup := `docker(){ if [[ $2 == inspect ]]; then echo start >>log; sleep .1; echo end >>log; fi; }`
		if _, err := exec.LookPath("flock"); err != nil {
			if _, err := exec.LookPath("python3"); err != nil {
				t.Skip("requires flock or Python")
			}
			setup += `; flock(){ python3 -c 'import fcntl as f,sys
f.flock(int(sys.argv[-1]), {"-x":f.LOCK_EX,"-s":f.LOCK_SH,"-u":f.LOCK_UN,"-n":f.LOCK_EX|f.LOCK_NB}[sys.argv[1]])' "$@"; }`
		}
		cmds := []*exec.Cmd{command(setup, RailpackBootstrap), command(setup, RailpackBootstrap)}
		for _, cmd := range cmds {
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
		}
		for _, cmd := range cmds {
			if err := cmd.Wait(); err != nil {
				t.Error(err)
			}
		}
		if data, err := os.ReadFile(dir + "/log"); err != nil || string(data) != "start\nend\nstart\nend\n" {
			t.Error(string(data), err)
		}
	})
}
