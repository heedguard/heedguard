package inventory

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/heedguard/heedguard/internal/contract"
)

func pyEnv(t *testing.T, dir, home string, links map[string]string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pyvenv.cfg"), []byte("home = "+home+"\nversion = 3.12.15\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, to := range links {
		if err := os.Symlink(to, filepath.Join(dir, "bin", name)); err != nil {
			t.Fatal(err)
		}
	}
}

// As uv, venv and virtualenv leave them.
func TestPythonEnvs(t *testing.T) {
	h := t.TempDir()
	py := filepath.Join(h, ".local/share/uv/python")
	old, minor := filepath.Join(py, "cpython-3.12.1-macos-aarch64-none"), filepath.Join(py, "cpython-3.12-macos-aarch64-none")
	pyenv := filepath.Join(h, ".pyenv/versions/3.12.1")

	exact := filepath.Join(h, ".local/share/uv/tools/exact")
	pyEnv(t, exact, old+"/bin", map[string]string{"python": old + "/bin/python3.12", "python3": "python"})
	// uv moves this link to the new release: it is not left without Python.
	pyEnv(t, filepath.Join(h, ".local/share/uv/tools/minor"), minor+"/bin", map[string]string{"python": minor + "/bin/python3.12", "python3": "python"})
	std := filepath.Join(h, "code/app/.venv")
	pyEnv(t, std, "/elsewhere/bin", map[string]string{"python": "python3", "python3": old + "/bin/python3"})
	poetry := filepath.Join(h, "Library/Caches/pypoetry/virtualenvs/app-py3.12")
	pyEnv(t, poetry, old+"/bin", nil)
	pipx := filepath.Join(h, ".local/pipx/venvs/black")
	pyEnv(t, pipx, pyenv+"/bin", nil)
	inside := filepath.Join(pyenv, "envs/work")
	pyEnv(t, inside, pyenv+"/bin", nil)
	// Another version whose name starts the same.
	pyEnv(t, filepath.Join(h, ".virtualenvs/other"), filepath.Join(h, ".pyenv/versions/3.12.10/bin"), nil)

	envs := PythonEnvs(Env{Home: h, PipxHomes: []string{filepath.Join(h, ".local/pipx")}, UVToolDir: filepath.Join(h, ".local/share/uv/tools")}, []string{std, filepath.Join(h, "gone")})
	for root, want := range map[string][]string{old: {exact, poetry, std}, pyenv: {pipx, inside}, minor: {filepath.Join(h, ".local/share/uv/tools/minor")}} {
		got := map[string]bool{}
		for _, p := range PinsOfPython(envs, root) {
			if p.Kind != contract.PinPythonEnv {
				t.Errorf("kind %q", p.Kind)
			}
			got[p.Path] = true
		}
		if len(got) != len(want) {
			t.Errorf("%s: %v, want %v", root, got, want)
		}
		for _, w := range want {
			if !got[w] {
				t.Errorf("%s: %s missing", root, w)
			}
		}
	}
}
