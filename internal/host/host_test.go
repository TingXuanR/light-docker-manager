package host

import "testing"

func TestParseDockerContexts(t *testing.T) {
	ndjson := `{"Name":"default","Description":"Current DOCKER_HOST","DockerEndpoint":"unix:///var/run/docker.sock","Current":false}
{"Name":"orbstack","Description":"OrbStack","DockerEndpoint":"unix:///Users/dev/.orbstack/run/docker.sock","Current":true}`
	ctxs := parseDockerContexts(ndjson)
	if len(ctxs) != 2 {
		t.Fatalf("expected 2 contexts, got %d", len(ctxs))
	}
	if ctxs[0].Name != "orbstack" || !ctxs[0].Current {
		t.Fatalf("expected current orbstack sorted first, got %+v", ctxs)
	}

	active := ResolveActiveContext(ctxs, "default")
	if active != "default" {
		t.Fatalf("expected preferred context default, got %q", active)
	}
	fallback := ResolveActiveContext(ctxs, "nonexistent")
	if fallback != "orbstack" {
		t.Fatalf("expected current context orbstack fallback, got %q", fallback)
	}
}

func TestParseHumanMemToMB(t *testing.T) {
	got := sumDockerStatsMemMB("512MiB / 8GiB\n1GiB / 8GiB\n")
	if got < 1535 || got > 1537 {
		t.Fatalf("expected ~1536 MiB, got %.2f", got)
	}
}
