package docker

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestHelperSSEProcess(t *testing.T) {
	if os.Getenv("GO_WANT_SSE_HELPER") != "1" {
		return
	}
	fmt.Println("tick-start")
	time.Sleep(550 * time.Millisecond)
	fmt.Println("tick-end")
	os.Exit(0)
}

func TestReadStreamLinesLongAndCR(t *testing.T) {
	var got []string
	readStreamLines(strings.NewReader("alpha\r\nbeta\r\n"), 64, func(line string) {
		got = append(got, line)
	})
	if len(got) != 2 || got[0] != "alpha" || got[1] != "beta" {
		t.Fatalf("unexpected CRLF lines: %#v", got)
	}

	got = nil
	readStreamLines(strings.NewReader("10%\r50%\r100%\r\n"), 64, func(line string) {
		got = append(got, line)
	})
	if len(got) != 3 || got[0] != "10%" || got[1] != "50%" || got[2] != "100%" {
		t.Fatalf("unexpected CR progress lines: %#v", got)
	}

	// Single >200KB UTF-8 line without newline must chunk cleanly on UTF-8 boundaries.
	bigLine := strings.Repeat("镜像层校验中-", 12000)
	got = nil
	readStreamLines(strings.NewReader(bigLine), 4096, func(line string) {
		if !utf8.ValidString(line) {
			t.Fatalf("emitted invalid UTF-8 chunk")
		}
		got = append(got, line)
	})
	if len(got) < 2 {
		t.Fatalf("expected multi-chunk emission, got %d chunks", len(got))
	}
	if strings.Join(got, "") != bigLine {
		t.Fatal("reconstructed chunked line does not match original content")
	}
}

func TestStreamCommandSSESurvivesServerReadTimeout(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_SSE_HELPER", "1")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv := &http.Server{
		ReadTimeout: 250 * time.Millisecond,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			StreamCommandSSEWithStdin(w, r, nil, "intro", nil, exe, "-test.run=^TestHelperSSEProcess$")
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	resp, err := http.Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, want := range []string{"tick-start", "tick-end", `event: done`, `"ok":true`} {
		if !strings.Contains(body, want) {
			t.Fatalf("SSE output missing %q (likely killed by ReadTimeout):\n%s", want, body)
		}
	}
}

func TestParseSafeVolumeMountpoint(t *testing.T) {
	if mp, err := parseSafeVolumeMountpoint(`{"Name":"app_data","Driver":"local","Mountpoint":"/var/lib/docker/volumes/app_data/_data","Options":null}`, "app_data"); err != nil || mp != "/var/lib/docker/volumes/app_data/_data" {
		t.Fatalf("expected standard local volume to pass, mp=%q err=%v", mp, err)
	}
	if mp, err := parseSafeVolumeMountpoint(`[{"Name":"app_data","Driver":"local","Mountpoint":"/home/alice/.local/share/docker/volumes/app_data/_data","Options":{}}]`, "app_data"); err != nil || mp == "" {
		t.Fatalf("expected rootless local volume to pass, mp=%q err=%v", mp, err)
	}

	unsafeCases := []string{
		`{"Name":"app_data","Driver":"local","Mountpoint":"/var/lib/docker/volumes/app_data/_data","Options":{"device":"/mnt/c/Users","o":"bind","type":"none"}}`,
		`{"Name":"app_data","Driver":"nfs","Mountpoint":"/var/lib/docker/volumes/app_data/_data","Options":null}`,
		`{"Name":"app_data","Driver":"local","Mountpoint":"/etc","Options":null}`,
		`{"Name":"other_vol","Driver":"local","Mountpoint":"/var/lib/docker/volumes/other_vol/_data","Options":null}`,
		`{"Name":"app_data","Driver":"local","Mountpoint":"/var/lib/docker/volumes/../etc/_data","Options":null}`,
	}
	for _, raw := range unsafeCases {
		if _, err := parseSafeVolumeMountpoint(raw, "app_data"); err == nil {
			t.Fatalf("expected unsafe volume inspect JSON to be rejected: %s", raw)
		}
	}
}

func TestExpandComposeRoot(t *testing.T) {
	if got := ExpandComposeRoot("~/docker", "/home/alice"); got != "/home/alice/docker" {
		t.Fatalf("got %q", got)
	}
	if got := ExpandComposeRoot("~", "/home/alice"); got != "/home/alice" {
		t.Fatalf("got %q", got)
	}
	if got := ExpandComposeRoot("/opt/stacks", "/home/alice"); got != "/opt/stacks" {
		t.Fatalf("got %q", got)
	}
}

func TestParsePortBindings(t *testing.T) {
	ports := ParsePortBindings("127.0.0.1:1080->1080/tcp, 127.0.0.1:8080->8080/tcp, 0.0.0.0:2283->2283/tcp, [::]:2283->2283/tcp, 127.0.0.1:8443->8443/tcp, ::1:3000->3000/tcp, 0.0.0.0:6881-6889->6881-6889/tcp")
	if len(ports) != 6 {
		t.Fatalf("expected 6 deduplicated ports, got %d (%+v)", len(ports), ports)
	}
	if ports[0].IsHTTP || ports[0].CopyVal != "127.0.0.1:1080" {
		t.Fatalf("unexpected port[0]: %+v", ports[0])
	}
	if !ports[1].IsHTTP || ports[1].URL != "http://127.0.0.1:8080" {
		t.Fatalf("unexpected port[1]: %+v", ports[1])
	}
	if !ports[2].IsHTTP || ports[2].URL != "http://127.0.0.1:2283" {
		t.Fatalf("unexpected port[2]: %+v", ports[2])
	}
	if !ports[3].IsHTTP || ports[3].URL != "https://127.0.0.1:8443" {
		t.Fatalf("unexpected https port[3]: %+v", ports[3])
	}
	if !ports[4].IsHTTP || ports[4].URL != "http://[::1]:3000" {
		t.Fatalf("unexpected ipv6 loopback port[4]: %+v", ports[4])
	}
	if ports[5].IsHTTP || ports[5].CopyVal != "127.0.0.1:6881-6889" {
		t.Fatalf("unexpected port range port[5]: %+v", ports[5])
	}

	smart := ParsePortBindings("0.0.0.0:7860->7860/tcp, 0.0.0.0:18080->80/tcp, 0.0.0.0:18443->443/tcp, 127.0.0.1:13306->3306/tcp, 127.0.0.1:15432->5432/tcp")
	if len(smart) != 5 {
		t.Fatalf("expected 5 smart ports, got %d (%+v)", len(smart), smart)
	}
	if !smart[0].IsHTTP || smart[0].URL != "http://127.0.0.1:7860" {
		t.Fatalf("expected 7860->7860 as http, got %+v", smart[0])
	}
	if !smart[1].IsHTTP || smart[1].URL != "http://127.0.0.1:18080" {
		t.Fatalf("expected 18080->80 as http, got %+v", smart[1])
	}
	if !smart[2].IsHTTP || smart[2].URL != "https://127.0.0.1:18443" {
		t.Fatalf("expected 18443->443 as https, got %+v", smart[2])
	}
	if smart[3].IsHTTP || smart[3].CopyVal != "127.0.0.1:13306" {
		t.Fatalf("expected 13306->3306 as non-http db port, got %+v", smart[3])
	}
	if smart[4].IsHTTP || smart[4].CopyVal != "127.0.0.1:15432" {
		t.Fatalf("expected 15432->5432 as non-http db port, got %+v", smart[4])
	}
}

func TestSafeComposeFilePathAndExternalMerge(t *testing.T) {
	if !isSafeComposeFilePath("/home/user/docker/app/compose.yaml") {
		t.Fatal("expected valid compose yaml path")
	}
	for _, bad := range []string{"", "relative/compose.yml", "/home/user/.env", "/home/user/../etc/compose.yml"} {
		if isSafeComposeFilePath(bad) {
			t.Fatalf("expected unsafe compose path %q", bad)
		}
	}

	scanOut := "0|web|docker-compose.yml|1|/home/user/docker/web/docker-compose.yml\n0|MyWebApp|docker-compose.yml|0|/home/user/docker/MyWebApp/docker-compose.yml\n0|redis-7.2|compose.yml|0|/home/user/docker/redis-7.2/compose.yml\n"
	lsRows := []composeLSRow{
		{Name: "web", Status: "running(1)", ConfigFiles: "/home/user/docker/web/docker-compose.yml"},
		{Name: "mywebapp", Status: "running(2)", ConfigFiles: "/home/user/docker/MyWebApp/docker-compose.yml"},
		{Name: "extapp", Status: "running(2)", ConfigFiles: "/opt/extapp/compose.yaml"},
		{Name: "badext", Status: "running(1)", ConfigFiles: "/opt/bad/../compose.yaml"},
	}
	projects := buildComposeProjects(scanOut, []string{"~/docker"}, lsRows)
	if len(projects) != 4 {
		t.Fatalf("expected 4 projects (MyWebApp, redis-7.2, web + extapp), got %d (%+v)", len(projects), projects)
	}
	var foundMyWebApp, foundRedis, foundExt bool
	for _, p := range projects {
		switch p.Name {
		case "MyWebApp":
			foundMyWebApp = !p.External && p.Running && p.ComposeName == "mywebapp"
		case "redis-7.2":
			foundRedis = !p.External && p.ComposeName == ""
		case "extapp":
			foundExt = p.External && p.ID == "ext:extapp" && p.ComposeName == "extapp"
		case "mywebapp":
			t.Fatalf("MyWebApp should not be duplicated as external project: %+v", p)
		}
	}
	if !foundMyWebApp || !foundRedis || !foundExt {
		t.Fatalf("missing expected projects (MyWebApp=%t redis=%t ext=%t): %+v", foundMyWebApp, foundRedis, foundExt, projects)
	}

	// Same-named stacks at different paths must never cross-hijack each other.
	dupScan := "0|web|docker-compose.yml|0|/home/user/docker/web/docker-compose.yml\n"
	dupLS := []composeLSRow{
		{Name: "web", Status: "running(1)", ConfigFiles: "/srv/prod/web/docker-compose.yml"},
	}
	dupProjs := buildComposeProjects(dupScan, []string{"~/docker"}, dupLS)
	if len(dupProjs) != 2 || dupProjs[0].Running || dupProjs[0].ComposeName != "" || !dupProjs[1].External || !dupProjs[1].Running {
		t.Fatalf("expected stopped local web + running external web without cross-hijack, got %+v", dupProjs)
	}

	// External Compose basename allowlist blocks arbitrary YAML configs.
	if !isSafeExternalComposeFilePath("/opt/app/docker-compose.prod.yml") || !isSafeExternalComposeFilePath("/opt/app/compose.yaml") {
		t.Fatal("expected standard compose filenames to pass external check")
	}
	if isSafeExternalComposeFilePath("/home/user/.config/app/secrets.yaml") {
		t.Fatal("expected arbitrary non-compose YAML path to be rejected for external read")
	}
}

func TestParseVolumeDFJSON(t *testing.T) {
	raw := `[{"Name":"vol_a","Size":"37MB","Links":"1"},{"Name":"vol_b","Size":"0B","Links":"0"}]`
	sizes, links := parseVolumeDFJSON(raw)
	if len(sizes) != 2 || sizes["vol_a"] != "37MB" || links["vol_a"] != 1 || links["vol_b"] != 0 {
		t.Fatalf("unexpected parsed df json: sizes=%+v links=%+v", sizes, links)
	}
}

func TestWriteSSEFrame(t *testing.T) {
	var buf bytes.Buffer
	writeSSEFrame(&buf, "line", "hello\nworld")
	writeSSEFrame(&buf, "line", "")
	want := "event: line\ndata: hello\ndata: world\n\nevent: line\ndata: \n\n"
	if buf.String() != want {
		t.Fatalf("SSE frame mismatch:\ngot:  %q\nwant: %q", buf.String(), want)
	}
}

func TestMergeDaemonJSONMirrorsPreservesNVIDIARuntime(t *testing.T) {
	existing := `{
  "features": { "cdi": true },
  "runtimes": {
    "nvidia": {
      "args": [],
      "path": "nvidia-container-runtime"
    }
  },
  "data-root": "/var/lib/docker"
}`
	merged, err := MergeDaemonJSONMirrors([]byte(existing), []string{"https://abc123.mirror.aliyuncs.com"}, true, true)
	if err != nil {
		t.Fatalf("MergeDaemonJSONMirrors failed: %v", err)
	}
	s := string(merged)
	for _, want := range []string{
		"nvidia-container-runtime",
		`"data-root": "/var/lib/docker"`,
		`"cdi": true`,
		"https://abc123.mirror.aliyuncs.com",
		`"log-driver": "json-file"`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in merged daemon.json:\n%s", want, s)
		}
	}

	// Clearing mirrors removes registry-mirrors while keeping runtimes intact.
	cleared, err := MergeDaemonJSONMirrors(merged, nil, true, false)
	if err != nil {
		t.Fatalf("clearing mirrors failed: %v", err)
	}
	if strings.Contains(string(cleared), "registry-mirrors") || !strings.Contains(string(cleared), "nvidia-container-runtime") {
		t.Fatalf("unexpected cleared daemon.json:\n%s", string(cleared))
	}

	// Invalid existing JSON must fail safely instead of wiping the file.
	if _, err := MergeDaemonJSONMirrors([]byte("{broken"), []string{"https://a.mirror.aliyuncs.com"}, true, false); err == nil {
		t.Fatal("expected error for malformed daemon.json")
	}
}

func TestHardenedSetupScriptsAndMirrorDeduplication(t *testing.T) {
	for _, tc := range []struct {
		name   string
		script string
		wants  []string
	}{
		{
			name:   "installDockerScript",
			script: installDockerScript,
			wants:  []string{"mktemp -d", "-L /etc/apt/keyrings/docker.gpg", `[ ! -s "$TMP_DIR/docker.gpg.asc" ]`, `[ ! -s "$TMP_DIR/get-docker.sh" ]`, "trap 'rm -rf \"$TMP_DIR\"' EXIT INT TERM"},
		},
		{
			name:   "switchAptAliyunScript",
			script: switchAptAliyunScript,
			wants:  []string{`[ ! -L "$f" ]`, `[ ! -L "${f}.bak.wslmgr" ]`},
		},
		{
			name:   "readDaemonJSONRootScript",
			script: readDaemonJSONRootScript,
			wants:  []string{"head -c 1048576 /etc/docker/daemon.json", "-L /etc/docker/daemon.json"},
		},
		{
			name:   "writeDaemonJSONRootScript",
			script: writeDaemonJSONRootScript,
			wants:  []string{`trap 'rm -f "$tmp"' EXIT INT TERM`, "-L /etc/docker/daemon.json"},
		},
	} {
		for _, w := range tc.wants {
			if !strings.Contains(tc.script, w) {
				t.Fatalf("%s missing hardened guard %q", tc.name, w)
			}
		}
	}
	if strings.Contains(installDockerScript, "| sh") || strings.Contains(installDockerScript, "| gpg --dearmor") {
		t.Fatal("installDockerScript must not pipe curl directly into sh/gpg without pipe-safe temp download check")
	}

	mirrors, err := NormalizeMirrorList([]string{"abc12345", "https://abc12345.mirror.aliyuncs.com/", "https://docker.m.daocloud.io/"})
	if err != nil {
		t.Fatalf("NormalizeMirrorList failed: %v", err)
	}
	if len(mirrors) != 2 || mirrors[0] != "https://abc12345.mirror.aliyuncs.com" || mirrors[1] != "https://docker.m.daocloud.io" {
		t.Fatalf("unexpected normalized mirror list: %#v", mirrors)
	}

	defMirrors, err := NormalizeMirrorList([]string{DefaultRegistryMirror})
	if err != nil || len(defMirrors) != 1 || defMirrors[0] != "https://docker.m.daocloud.io" {
		t.Fatalf("expected DefaultRegistryMirror to normalize cleanly, got %#v err=%v", defMirrors, err)
	}
	merged, err := MergeDaemonJSONMirrors([]byte(`{"features":{"containerd-snapshotter":true},"runtimes":{"nvidia":{"path":"nvidia-container-runtime"}}}`), defMirrors, true, false)
	if err != nil || !strings.Contains(string(merged), `"https://docker.m.daocloud.io"`) || !strings.Contains(string(merged), `"nvidia"`) {
		t.Fatalf("expected MergeDaemonJSONMirrors to preserve runtimes & add DefaultRegistryMirror, got %s err=%v", string(merged), err)
	}
}
