package main

import (
	"bytes"
	"debug/macho"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestJoinKeepsEveryBinaryUnchanged(t *testing.T) {
	if testing.Short() {
		t.Skip("builds binaries")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src, []byte("package main\n\nfunc main() { println(\"ok\") }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var slices [][]byte
	for _, arch := range []string{"amd64", "arm64"} {
		bin := filepath.Join(dir, arch)
		cmd := exec.Command("go", "build", "-o", bin, src)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=darwin", "GOARCH="+arch)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		b, err := os.ReadFile(bin)
		if err != nil {
			t.Fatal(err)
		}
		slices = append(slices, b)
	}
	data, err := join(slices)
	if err != nil {
		t.Fatal(err)
	}
	fat, err := macho.NewFatFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []macho.Cpu{macho.CpuAmd64, macho.CpuArm64} {
		a := fat.Arches[i]
		if a.Cpu != want || a.Offset%(1<<align) != 0 || !bytes.Equal(data[a.Offset:a.Offset+a.Size], slices[i]) {
			t.Errorf("slice %d: %v at %d", i, a.Cpu, a.Offset)
		}
	}
	if _, err := join([][]byte{slices[0], slices[0]}); err == nil {
		t.Error("joined two binaries for the same processor")
	}
}
