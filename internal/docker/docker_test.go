package docker

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParsePortBindings(t *testing.T) {
	raw := "0.0.0.0:8080->80/tcp, [::]:8080->80/tcp, 127.0.0.1:5432->5432/tcp"
	got := ParsePortBindings(raw)
	if len(got) != 2 {
		t.Fatalf("expected 2 deduplicated bindings, got %+v", got)
	}
	if got[0].HostPort != "8080" || got[1].HostPort != "5432" {
		t.Fatalf("unexpected bindings: %+v", got)
	}
}

func TestBuildComposeProjects(t *testing.T) {
	lsJSON := `[{"Name":"webstack","Status":"running(2)","ConfigFiles":"/Users/dev/Projects/webstack/docker-compose.yml"}]`
	scanned := []string{
		"/Users/dev/Projects/webstack/docker-compose.yml",
		"/Users/dev/Projects/redis/compose.yaml",
	}
	projs := buildComposeProjects(lsJSON, scanned)
	if len(projs) != 2 {
		t.Fatalf("expected 2 projects, got %+v", projs)
	}
}

func TestParseVolumeDFJSON(t *testing.T) {
	raw := `{"Volumes":[{"Name":"pgdata","Size":"128MB","Links":"1"}]}`
	m := parseVolumeDFJSON(raw)
	if m["pgdata"].Size != "128MB" || m["pgdata"].Links != 1 {
		t.Fatalf("unexpected volume df parse: %+v", m)
	}
}

func TestMergeDaemonJSONMirrorsPreservesKeys(t *testing.T) {
	orig := `{"experimental":true,"registry-mirrors":["https://old.example.com"]}`
	out, err := MergeDaemonJSONMirrors(orig, []string{"https://docker.m.daocloud.io"})
	if err != nil {
		t.Fatalf("MergeDaemonJSONMirrors failed: %v", err)
	}
	if !strings.Contains(out, `"experimental": true`) || !strings.Contains(out, `"https://docker.m.daocloud.io"`) {
		t.Fatalf("unexpected merged daemon.json:\n%s", out)
	}
	mirrors := ParseDaemonJSONMirrors(out)
	if len(mirrors) != 1 || mirrors[0] != "https://docker.m.daocloud.io" {
		t.Fatalf("ParseDaemonJSONMirrors mismatch: %+v", mirrors)
	}
}

func TestNormalizeMirrorList(t *testing.T) {
	out, err := NormalizeMirrorList([]string{
		"https://docker.m.daocloud.io/",
		"https://docker.m.daocloud.io",
		"",
	})
	if err != nil {
		t.Fatalf("NormalizeMirrorList failed: %v", err)
	}
	if len(out) != 1 || out[0] != "https://docker.m.daocloud.io" {
		t.Fatalf("unexpected mirror list: %+v", out)
	}
}

func TestWriteSSEFrame(t *testing.T) {
	rec := httptest.NewRecorder()
	writeSSEFrame(rec, rec, "log", "line1\nline2")
	got := rec.Body.String()
	want := "event: log\ndata: line1\ndata: line2\n\n"
	if got != want {
		t.Fatalf("SSE frame mismatch:\ngot:  %q\nwant: %q", got, want)
	}
}

func TestReadStreamLines(t *testing.T) {
	var lines []string
	err := readStreamLines(bytes.NewBufferString("a\r\nb\rc"), func(s string) {
		lines = append(lines, s)
	})
	if err != nil {
		t.Fatalf("readStreamLines error: %v", err)
	}
	if len(lines) != 3 || lines[0] != "a" || lines[1] != "b" || lines[2] != "c" {
		t.Fatalf("unexpected lines: %+v", lines)
	}
}
