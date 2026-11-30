package main

import (
	"context"
	"light-docker-manager/internal/config"
	"light-docker-manager/internal/security"
	"light-docker-manager/internal/server"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"
)

var AppVersion = "1.0.0-mac"

func openBrowser(urlStr string) {
	switch runtime.GOOS {
	case "darwin":
		_ = exec.Command("/usr/bin/open", urlStr).Start()
	default:
		log.Printf("请手动在浏览器打开: %s", urlStr)
	}
}

func browserBootstrapURL(addr, token string) string {
	return fmt.Sprintf("http://%s/#token=%s", addr, token)
}

func probeExistingInstance(addr, token string) bool {
	if _, _, ok := security.IsLoopbackListenAddr(addr); !ok {
		return false
	}
	rawNonce, err := security.GenerateRandomToken()
	if err != nil || len(rawNonce) < 32 {
		return false
	}
	nonce := rawNonce[:32]

	client := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := client.Get("http://" + addr + "/api/health?nonce=" + nonce)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var payload struct {
		OK    bool   `json:"ok"`
		App   string `json:"app"`
		Proof string `json:"proof"`
	}
	if json.NewDecoder(resp.Body).Decode(&payload) != nil {
		return false
	}
	return payload.OK && payload.App == "light-docker-manager" && security.VerifyHealthProof(token, nonce, payload.Proof)
}

func main() {
	// Strip macOS LaunchServices -psn_* process serial arguments before flag parsing.
	filteredArgs := os.Args[:1]
	for _, arg := range os.Args[1:] {
		if !strings.HasPrefix(arg, "-psn_") {
			filteredArgs = append(filteredArgs, arg)
		}
	}
	os.Args = filteredArgs

	addrFlag := flag.String("addr", "", "监听地址，仅允许本地回环 (如 127.0.0.1:19876)")
	noBrowser := flag.Bool("no-browser", false, "启动后不自动打开浏览器")
	showVersion := flag.Bool("version", false, "显示版本信息")
	flag.Parse()

	if *showVersion {
		fmt.Printf("Light Docker Manager (macOS ARM64) %s\n", AppVersion)
		return
	}

	cfgPath, err := config.ResolveConfigPath()
	if err != nil {
		log.Fatalf("无法确定配置文件路径: %v", err)
	}
	cfg, err := config.LoadFrom(cfgPath)
	if err != nil {
		log.Printf("读取配置失败，使用默认配置: %v", err)
	}
	if *addrFlag != "" {
		cfg.ListenAddr = *addrFlag
	}
	validated, err := config.ValidateAppConfig(cfg)
	if err != nil {
		log.Fatalf("配置校验失败: %v", err)
	}
	cfg = validated

	token, _, err := security.LoadOrCreateSessionToken()
	if err != nil {
		log.Fatalf("初始化本地访问令牌失败: %v", err)
	}

	if existing := security.LoadInstanceAddr(); existing != "" && probeExistingInstance(existing, token) {
		if !*noBrowser {
			openBrowser(browserBootstrapURL(existing, token))
		}
		return
	}
	if probeExistingInstance(cfg.ListenAddr, token) {
		if !*noBrowser {
			openBrowser(browserBootstrapURL(cfg.ListenAddr, token))
		}
		return
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			log.Fatalf("无法监听本地端口: %v", err)
		}
	}
	actualAddr := ln.Addr().String()
	security.SaveInstanceInfo(actualAddr)
	defer security.ClearInstanceInfo(actualAddr)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	state := server.NewState(cfg, cfgPath, token, AppVersion, stop)
	srv := &http.Server{
		Handler:           state.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(_ net.Listener) context.Context { return ctx },
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	url := browserBootstrapURL(actualAddr, token)
	log.Printf("Light Docker Manager (macOS) 已启动: http://%s", actualAddr)
	if !*noBrowser {
		go func() {
			time.Sleep(250 * time.Millisecond)
			openBrowser(url)
		}()
	}

	state.StartIdleWatchdog(ctx, !*noBrowser)

	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("HTTP 服务异常退出: %v", err)
	}
}
