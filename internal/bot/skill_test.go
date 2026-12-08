package bot

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestSkillDoesNotRequireProfile(t *testing.T) {
	t.Setenv("SWITCHBOARD_BOT_PROFILE", filepath.Join(t.TempDir(), "nonexistent.sqlite3"))
	var out bytes.Buffer
	if err := Run([]string{"skill"}, nil, &out, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != skillText || out.Len() == 0 {
		t.Fatal("skill should print the embedded guide verbatim")
	}
}
