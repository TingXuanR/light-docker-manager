package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"light-docker-manager/internal/config"
	"light-docker-manager/internal/security"
	"light-docker-manager/internal/server"
	"light-docker-manager/internal/wsl"
)

var AppVersion = "1.0.0"

func openBrowser(url string) {
	_ = exec.Command(wsl.System32Exe("rundll32.exe"), "url.dll,FileProtocolHandler", url).Start()
}

func browserBootstrapURL(addr, token string) string {
	if token == "" {
		return "http://" + addr
	}
	return "http://" + addr + "/#token=" + token
}

func probeExistingInstance(addr string) bool {
	client := &http.Client{Timeout: 700 * time.Millisecond}
	resp, err := client.Get("http://" + addr + "/api/health")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var payload struct {
		App string `json:"app"`
	}
	if json.NewDecoder(resp.Body).Decode(&payload) != nil {
		return false
	}
	return payload.App == "light-docker-manager"
}

func main() {
	cfgPath := config.ResolveConfigPath()
	cfg := config.LoadFrom(cfgPath)

	addr := flag.String("addr", cfg.ListenAddr, "local listen address (loopback only)")
	noBrowser := flag.Bool("no-browser", false, "do not launch browser automatically")
	flag.Parse()

	addrExplicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "addr" {
			addrExplicit = true
		}
	})

	if _, _, ok := security.IsLoopbackListenAddr(*addr); !ok {
		fmt.Fprintf(os.Stderr, "refusing non-loopback listen address %q (use 127.0.0.1:<port>, localhost:<port>, or [::1]:<port>)\n", *addr)
		os.Exit(2)
	}

	token, tokenPath, tokErr := security.LoadOrCreateSessionToken()
	if tokErr != nil || token == "" {
		token = security.GenerateRandomToken()
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		if probeExistingInstance(*addr) {
			if *noBrowser {
				fmt.Fprintf(os.Stderr, "light-docker-manager is already running on %s\n", *addr)
				os.Exit(1)
			}
			openBrowser(browserBootstrapURL(*addr, token))
			return
		}
		if *noBrowser {
			fmt.Fprintf(os.Stderr, "failed to bind %s: %v\n", *addr, err)
			os.Exit(1)
		}
		if !addrExplicit {
			if prevAddr := security.LoadInstanceAddr(); prevAddr != "" && prevAddr != *addr && probeExistingInstance(prevAddr) {
				openBrowser(browserBootstrapURL(prevAddr, token))
				return
			}
		}
		// Fallback to any free localhost port if another unrelated process owns the default port.
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return
		}
	}
	actualAddr := ln.Addr().String()
	if !addrExplicit {
		security.SaveInstanceInfo(actualAddr)
	}

	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	baseCtx, cancelBase := context.WithCancel(sigCtx)
	defer cancelBase()

	st := server.NewState(cfg, cfgPath, AppVersion)
	st.SetAuthToken(token)
	st.SetTokenHintPath(tokenPath)
	var srv *http.Server
	shutdownFn := func() {
		time.Sleep(150 * time.Millisecond)
		cancelBase()
		if srv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := srv.Shutdown(ctx); err != nil {
				_ = srv.Close()
			}
		}
	}

	srv = &http.Server{
		Handler:           server.BuildHandler(st, actualAddr, shutdownFn),
		BaseContext:       func(_ net.Listener) context.Context { return baseCtx },
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	go func() {
		<-sigCtx.Done()
		cancelBase()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			_ = srv.Close()
		}
	}()

	if !*noBrowser {
		go func() {
			time.Sleep(150 * time.Millisecond)
			openBrowser(browserBootstrapURL(actualAddr, token))
		}()
	}

	st.StartIdleWatchdog(baseCtx, !*noBrowser, shutdownFn)

	_ = srv.Serve(ln)
}
