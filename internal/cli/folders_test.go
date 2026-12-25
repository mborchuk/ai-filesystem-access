package cli

import (
	"slices"
	"testing"
)

func TestSplitFolders(t *testing.T) {
	rest, f, err := splitFolders([]string{"--client", "x", readFolders, "/a", "/b c", writeFolders, "/d"})
	if err != nil || !slices.Equal(rest, []string{"--client", "x"}) || !slices.Equal(f.read, []string{"/a", "/b c"}) || !slices.Equal(f.write, []string{"/d"}) {
		t.Fatalf("%v %+v %v", rest, f, err)
	}
	if _, f, err = splitFolders([]string{readFolders, "", writeFolders, "${user_config.write_folders}"}); err != nil || f == nil || len(f.read)+len(f.write) != 0 {
		t.Fatalf("unfilled settings: %+v %v", f, err)
	}
	if _, f, _ = splitFolders([]string{"--client", "x"}); f != nil {
		t.Fatalf("no folder options: %+v", f)
	}
	if _, _, err = splitFolders([]string{readFolders, "/a", "--client", "x"}); err == nil {
		t.Fatal("an option after the folders was taken as a folder")
	}
}
