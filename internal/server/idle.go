package server

import (
	"context"
	"time"

	"light-docker-manager/internal/docker"
	"light-docker-manager/internal/wsl"
)

// TouchActivity records user/UI activity so idle auto-exit timers reset.
func (s *State) TouchActivity() {
	s.lastActivityUnix.Store(time.Now().Unix())
}

// IsBusy reports whether an active streaming/mutating task or log tail is in progress.
func (s *State) IsBusy() bool {
	return s.taskBusy.Load() || s.activeLogStreams.Load() > 0
}

func (s *State) resetZeroRunningTimer() {
	s.idleMu.Lock()
	s.zeroRunningSince = time.Time{}
	s.zeroRunningDistro = ""
	s.idleMu.Unlock()
}

// StartIdleWatchdog periodically checks idle auto-exit and zero-container WSL auto-sleep policies.
func (s *State) StartIdleWatchdog(ctx context.Context, allowAutoExit bool, shutdownFn func()) {
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				s.evaluateIdleTick(
					ctx,
					now,
					allowAutoExit,
					shutdownFn,
					isDistroCurrentlyRunning,
					docker.CountRunningContainers,
					wsl.StopDistro,
				)
			}
		}
	}()
}

func isDistroCurrentlyRunning(ctx context.Context, distro string) bool {
	for _, d := range wsl.ListDistrosCached(ctx, true) {
		if d.Name == distro {
			return d.State == "Running"
		}
	}
	return false
}

func (s *State) evaluateIdleTick(
	ctx context.Context,
	now time.Time,
	allowAutoExit bool,
	shutdownFn func(),
	distroRunningFn func(context.Context, string) bool,
	countRunningFn func(context.Context, string) (int, error),
	stopDistroFn func(context.Context, string) (string, error),
) {
	cfg, _ := s.snapshot()

	if allowAutoExit && cfg.AutoExitMinutes > 0 {
		if s.IsBusy() {
			s.lastActivityUnix.Store(now.Unix())
		} else {
			last := time.Unix(s.lastActivityUnix.Load(), 0)
			if now.Sub(last) >= time.Duration(cfg.AutoExitMinutes)*time.Minute {
				if s.autoExitFired.CompareAndSwap(false, true) && shutdownFn != nil {
					go shutdownFn()
					return
				}
			}
		}
	}

	if cfg.AutoSleepMinutes <= 0 {
		s.resetZeroRunningTimer()
		return
	}

	distro, _ := s.activeDistro(ctx)
	if distro == "" {
		distro = cfg.SelectedDistro
	}
	if distro == "" || s.IsBusy() || !distroRunningFn(ctx, distro) {
		s.resetZeroRunningTimer()
		return
	}

	cnt, err := countRunningFn(ctx, distro)
	// Hard safety rule: never sleep WSL while ANY container is running or on query error.
	if err != nil || cnt > 0 {
		s.resetZeroRunningTimer()
		return
	}

	s.idleMu.Lock()
	if s.zeroRunningSince.IsZero() || s.zeroRunningDistro != distro {
		s.zeroRunningSince = now
		s.zeroRunningDistro = distro
		s.idleMu.Unlock()
		return
	}
	elapsed := now.Sub(s.zeroRunningSince)
	s.idleMu.Unlock()

	if elapsed >= time.Duration(cfg.AutoSleepMinutes)*time.Minute && !s.IsBusy() {
		// Re-verify right before shutting down WSL in case a container just started.
		if cnt2, err2 := countRunningFn(ctx, distro); err2 == nil && cnt2 == 0 && !s.IsBusy() {
			s.resetZeroRunningTimer()
			_, _ = stopDistroFn(ctx, distro)
		} else {
			s.resetZeroRunningTimer()
		}
	}
}
