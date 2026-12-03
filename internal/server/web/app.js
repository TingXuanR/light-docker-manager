(() => {
  const XHR = { 'X-Requested-With': 'light-docker-manager' };
  const DEFAULT_REGISTRY_MIRROR = 'https://docker.m.daocloud.io';
  const $ = (id) => document.getElementById(id);

  const ICO = {
    ext: `<svg class="ico-xs" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9.5 2.5h4v4"/><path d="M6.5 9.5l7-7"/><path d="M12.5 9v3.5a1 1 0 0 1-1 1h-8a1 1 0 0 1-1-1v-8a1 1 0 0 1 1-1H7"/></svg>`,
    copy: `<svg class="ico-xs" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.5"/><path d="M3.5 10.5H3a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v.5"/></svg>`,
    check: `<svg class="ico-xs" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.5 8.5l3 3 6-6.5"/></svg>`,
    trash: `<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.5 4h11"/><path d="M5.5 4V2.75A.75.75 0 0 1 6.25 2h3.5a.75.75 0 0 1 .75.75V4"/><path d="M4 4l.75 9a1 1 0 0 0 1 .9h4.5a1 1 0 0 0 1-.9L12 4"/></svg>`,
  };

  const TEMPLATES = {
    blank: `services:\n  app:\n    image: alpine:latest\n    command: ["sleep", "infinity"]\n    restart: unless-stopped\n`,
    nginx: `services:\n  web:\n    image: nginx:alpine\n    ports:\n      - "127.0.0.1:8088:80"\n    restart: unless-stopped\n`,
    redis: `services:\n  redis:\n    image: redis:7-alpine\n    ports:\n      - "127.0.0.1:6379:6379"\n    volumes:\n      - redis_data:/data\n    restart: unless-stopped\n\nvolumes:\n  redis_data:\n`,
    mysql: `services:\n  mysql:\n    image: mysql:8.0\n    environment:\n      MYSQL_ROOT_PASSWORD: change_me_123\n      MYSQL_DATABASE: app_db\n    ports:\n      - "127.0.0.1:3306:3306"\n    volumes:\n      - mysql_data:/var/lib/mysql\n    restart: unless-stopped\n\nvolumes:\n  mysql_data:\n`,
  };

  const RUN_PRESETS = {
    nginx: { image: 'nginx:alpine', name: 'nginx-web', ports: '127.0.0.1:8080:80', volumes: '', env: 'TZ=Asia/Shanghai' },
    redis: { image: 'redis:7-alpine', name: 'redis-local', ports: '127.0.0.1:6379:6379', volumes: 'redis_data:/data', env: 'TZ=Asia/Shanghai' },
    mysql: { image: 'mysql:8.0', name: 'mysql-local', ports: '127.0.0.1:3306:3306', volumes: 'mysql_data:/var/lib/mysql', env: 'MYSQL_ROOT_PASSWORD=change_me_123\nMYSQL_DATABASE=app_db\nTZ=Asia/Shanghai' },
    postgres: { image: 'postgres:16-alpine', name: 'postgres-local', ports: '127.0.0.1:5432:5432', volumes: 'pg_data:/var/lib/postgresql/data', env: 'POSTGRES_PASSWORD=change_me_123\nPOSTGRES_DB=app_db\nTZ=Asia/Shanghai' },
    reset: { image: '', name: '', ports: '', volumes: '', env: '' },
  };

  const state = {
    view: 'containers',
    exportKind: 'image',
    settingsTab: 'setup',
    settingsVisited: false,
    containerFilter: 'all',
    containerSearch: '',
    imageFilter: 'all',
    imageSearch: '',
    volumeFilter: 'all',
    volumeSearch: '',
    backupKind: 'images',
    autoWslLoc: false,
    mirrorsClearedByUser: false,
    authToken: '',
    overview: null,
    containers: [],
    compose: [],
    images: [],
    volumes: [],
    backups: null,
    logAbort: null,
    logRafId: 0,
    logLines: [],
    logRenderedCount: 0,
    logNeedsFullSync: false,
    currentLogId: '',
    taskLines: [],
    taskRafId: 0,
    editorProjectId: '',
    editorReadOnly: false,
    composeLoadedOnce: false,
    lastDistroKey: '',
    busyActions: 0,
    statsWarmupTimer: null,
    statsWarmupDone: false,
    refreshSeq: 0,
    setupSeq: 0,
    refreshInFlight: false,
    sigContainers: '',
    sigCompose: '',
    sigImages: '',
    sigVolumes: '',
    sigBackups: '',
    restoreVolumeFile: '',
    taskAbort: null,
    confirmAction: null,
    popoverOpen: false,
    toastHovered: false,
    shuttingDown: false,
    heartbeatTimerId: null,
    refreshTimerId: null,
  };

  function attemptCloseWindow() {
    try { window.open('', '_self'); } catch {}
    try { window.close(); } catch {}
  }

  function enterShutdownState() {
    state.shuttingDown = true;
    if (state.heartbeatTimerId) {
      clearInterval(state.heartbeatTimerId);
      state.heartbeatTimerId = null;
    }
    if (state.refreshTimerId) {
      clearInterval(state.refreshTimerId);
      state.refreshTimerId = null;
    }
    if (state.statsWarmupTimer) {
      clearTimeout(state.statsWarmupTimer);
      state.statsWarmupTimer = null;
    }
    closeLogsDrawer();
    closeAllPopovers();
    ['editor-backdrop', 'new-compose-backdrop', 'settings-backdrop', 'pull-backdrop', 'run-container-backdrop', 'export-backdrop', 'restore-vol-backdrop', 'auth-backdrop', 'confirm-backdrop'].forEach((id) => {
      if ($(id)) $(id).hidden = true;
    });
    document.title = '已退出 · Light Docker Manager';
    attemptCloseWindow();
    if ($('shutdown-overlay')) $('shutdown-overlay').hidden = false;
    setTimeout(attemptCloseWindow, 120);
  }

  function toast(msg, type = 'ok') {
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = msg;
    el.title = '点击关闭';
    let remaining = 3200;
    let lastTick = Date.now();
    const timer = setInterval(() => {
      if (state.toastHovered || document.hidden) {
        lastTick = Date.now();
        return;
      }
      remaining -= Date.now() - lastTick;
      lastTick = Date.now();
      if (remaining <= 0) {
        clearInterval(timer);
        el.remove();
      }
    }, 250);
    el.addEventListener('click', () => {
      clearInterval(timer);
      el.remove();
    });
    $('toaster').appendChild(el);
  }

  function authHeaders(extra = {}) {
    return {
      ...XHR,
      ...(state.authToken ? { 'X-Auth-Token': state.authToken } : {}),
      ...extra,
    };
  }

  function showAuthPrompt(hintFile) {
    if (hintFile) {
      $('auth-token-hint').textContent = `请输入本机令牌（位于 ${hintFile}）：`;
    }
    if ($('auth-backdrop').hidden) {
      $('auth-backdrop').hidden = false;
      $('auth-token-input').focus();
    }
  }

  async function api(url, opts = {}) {
    const method = (opts.method || 'GET').toUpperCase();
    const headers = authHeaders(opts.headers || {});
    if (method !== 'GET' && opts.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const timeoutMs = opts.timeoutMs || 35000;
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), timeoutMs);
    if (opts.signal) {
      if (opts.signal.aborted) ac.abort();
      else opts.signal.addEventListener('abort', () => ac.abort(), { once: true });
    }
    try {
      const resp = await fetch(url, { ...opts, method, headers, signal: ac.signal });
      const data = await resp.json().catch(() => ({}));
      if (resp.status === 401 && url !== '/api/auth/session') {
        showAuthPrompt(data.tokenFile);
      }
      if (!resp.ok) throw new Error(data.error || `请求失败 (${resp.status})`);
      return data;
    } catch (err) {
      if (err && err.name === 'AbortError' && !opts.signal?.aborted) {
        throw new Error('请求超时');
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  async function withBtnBusy(btn, fn) {
    if (!btn) return fn();
    state.busyActions++;
    btn.disabled = true;
    const isIconOnly = btn.classList.contains('icon-btn');
    const prevHTML = btn.innerHTML;
    if (isIconOnly) {
      btn.classList.add('spinning');
    } else {
      btn.innerHTML = `<span class="spinner"></span><span>处理中</span>`;
    }
    try {
      return await fn();
    } finally {
      state.busyActions = Math.max(0, state.busyActions - 1);
      btn.disabled = false;
      if (isIconOnly) {
        btn.classList.remove('spinning');
      } else {
        btn.innerHTML = prevHTML;
      }
    }
  }

  function closeAllPopovers() {
    $('sys-popover').hidden = true;
    $('sys-menu-anchor')?.classList.remove('open');
    state.popoverOpen = false;
  }

  function updateThemeTitle() {
    const isDark = document.documentElement.dataset.theme === 'dark';
    const tip = isDark ? '切换为浅色界面' : '切换为深色界面';
    $('btn-theme').dataset.tip = tip;
    $('btn-theme').setAttribute('aria-label', tip);
  }

  function initTheme() {
    const saved = localStorage.getItem('wsl_mgr_theme');
    if (saved === 'dark' || saved === 'light') {
      document.documentElement.dataset.theme = saved;
    } else if (window.matchMedia('(prefers-color-scheme: dark)').matches) {
      document.documentElement.dataset.theme = 'dark';
    } else {
      document.documentElement.dataset.theme = 'light';
    }
    updateThemeTitle();
    $('btn-theme').addEventListener('click', () => {
      const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
      document.documentElement.dataset.theme = next;
      localStorage.setItem('wsl_mgr_theme', next);
      updateThemeTitle();
    });
  }

  function switchView(view) {
    closeAllPopovers();
    state.view = view;
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${view}`));
    refreshAll();
  }

  function shortImageName(img) {
    if (!img) return '--';
    const parts = img.split('/');
    if (parts.length >= 3 && (parts[0].includes('.') || parts[0].includes(':'))) {
      return parts.slice(1).join('/');
    }
    return img;
  }

  function sanitizeArchiveName(s) {
    const replaced = String(s || '').replace(/[/:@\s]/g, '_').replace(/[^a-zA-Z0-9._-]/g, '');
    const trimmed = replaced.replace(/^[._-]+|[._-]+$/g, '');
    return trimmed || 'backup';
  }

  function setExportKind(kind) {
    state.exportKind = kind;
    document.querySelectorAll('#export-type-switch .seg').forEach((b) => b.classList.toggle('active', b.dataset.kind === kind));
    $('export-image-field').hidden = kind !== 'image';
    $('export-volume-field').hidden = kind !== 'volume';
  }

  async function openExportModal(defaultKind) {
    const jobs = [];
    if (!state.images.length && !state.volumes.length && state.overview?.dockerRunning) {
      jobs.push(api('/api/images').then(renderImages).catch(() => {}));
      jobs.push(api('/api/volumes').then(renderVolumes).catch(() => {}));
    }
    if (!state.backups) {
      jobs.push(api('/api/backups').then(renderBackups).catch(() => {}));
    }
    if (jobs.length) await Promise.all(jobs);
    if (defaultKind) setExportKind(defaultKind);
    $('export-backdrop').hidden = false;
  }

  function startExportImage(ref) {
    if (!ref) return;
    const fname = sanitizeArchiveName(ref) + '.tar';
    const existing = (state.backups?.images || []).find((it) => it.name === fname);
    const go = () => runTaskStream(`导出镜像: ${ref}`, '/api/backups/export-image/stream', { ref });
    if (existing) {
      confirmDo('覆盖已有镜像备份', `镜像归档 "${fname}" (${existing.size}) 已存在，确认覆盖导出？`, go);
    } else {
      go();
    }
  }

  function startExportVolume(name) {
    if (!name) return;
    const fname = sanitizeArchiveName(name) + '.tar.gz';
    const existing = (state.backups?.volumes || []).find((it) => it.name === fname);
    const go = () => runTaskStream(`导出数据卷: ${name}`, '/api/backups/export-volume/stream', { name });
    if (existing) {
      confirmDo('覆盖已有数据卷备份', `数据卷归档 "${fname}" (${existing.size}) 已存在，确认覆盖导出？`, go);
    } else {
      go();
    }
  }

  function updateNavBadge(id, count) {
    const el = $(id);
    if (!el) return;
    if (count > 0) {
      el.hidden = false;
      el.textContent = String(count);
    } else {
      el.hidden = true;
    }
  }

  function setMeterPercent(barId, pct) {
    const bar = $(barId);
    if (!bar) return;
    const clamped = Math.max(0, Math.min(100, Math.round(pct || 0)));
    bar.setAttribute('width', String(clamped));
    bar.classList.toggle('warn', clamped >= 85);
  }

  const DIAG_ACTION_LABELS = {
    install_wsl: '去安装 WSL 2',
    upgrade_wsl2: '升级至 WSL 2',
    enable_systemd: '开启 systemd',
    install_docker: '去安装 Docker',
    fix_docker_perm: '修复权限',
    start_docker: '启动 Docker',
  };

  async function runSetupAction(action, btn, fromSetupDrawer = false) {
    if (action === 'install_wsl') {
      if (!fromSetupDrawer) {
        openSettingsDrawer('setup');
        return;
      }
      const distro = $('install-wsl-distro').value.trim() || 'Ubuntu-24.04';
      const location = $('install-wsl-location').value.trim();
      $('settings-backdrop').hidden = true;
      await runTaskStream(`安装 WSL 2 (${distro})`, '/api/setup/wsl/install/stream', { distro, location });
      return;
    }
    if (action === 'install_docker') {
      if (!fromSetupDrawer) {
        openSettingsDrawer('setup');
        return;
      }
      await triggerInstallDocker();
      return;
    }
    if (action === 'upgrade_wsl2') {
      const distro = state.overview?.selectedDistro || 'WSL';
      confirmDo(`升级 ${distro} 至 WSL 2`, '将执行 wsl --set-version 转换至 WSL 2（耗时视虚拟磁盘大小而定），确认继续？', async () => {
        $('settings-backdrop').hidden = true;
        await runTaskStream(`升级至 WSL 2: ${distro}`, '/api/setup/wsl/upgrade/stream', {});
      });
      return;
    }
    if (action === 'enable_systemd') {
      await withBtnBusy(btn, async () => {
        const res = await api('/api/setup/wsl/enable-systemd', { method: 'POST' });
        toast(res.output || '已启用 systemd 并重启 WSL');
        await refreshAll(true);
        if (!$('settings-backdrop').hidden) loadSetupStatus();
      });
      return;
    }
    if (action === 'fix_docker_perm') {
      await withBtnBusy(btn, async () => {
        const res = await api('/api/setup/docker/fix-permission', { method: 'POST' });
        toast(res.output || '已修复 docker 用户组权限');
        await refreshAll(true);
        if (!$('settings-backdrop').hidden) loadSetupStatus();
      });
      return;
    }
    if (action === 'start_docker') {
      await withBtnBusy(btn, async () => {
        await api('/api/wsl/restart-docker', { method: 'POST' });
        state.statsWarmupDone = false;
        toast('Docker 服务已启动');
        await refreshAll(true);
        if (!$('settings-backdrop').hidden) loadSetupStatus();
      });
    }
  }

  function renderDiagnostics(diags) {
    const issues = (diags || []).filter((d) => d.status !== 'ok');
    const banner = $('diag-banner');
    if (!issues.length) {
      banner.hidden = true;
      return;
    }
    banner.hidden = false;
    const list = $('diag-list');
    list.innerHTML = '';
    for (const d of issues) {
      const row = document.createElement('div');
      row.className = 'diag-row';
      const info = document.createElement('div');
      info.className = 'diag-info';
      const lbl = document.createElement('span');
      lbl.className = 'diag-label';
      lbl.textContent = d.label;
      const txt = document.createElement('span');
      txt.textContent = d.detail;
      info.append(lbl, txt);
      row.appendChild(info);

      if (d.action || d.fixCmd) {
        const fix = document.createElement('div');
        fix.className = 'diag-fix';
        if (d.fixCmd) {
          const code = document.createElement('code');
          code.textContent = d.fixCmd;
          const copyBtn = mkBtn('复制命令', 'btn btn-secondary btn-xs', () => {
            navigator.clipboard?.writeText(d.fixCmd);
            toast('已复制修复命令');
          });
          fix.append(code, copyBtn);
        }
        if (d.action && DIAG_ACTION_LABELS[d.action]) {
          const actBtn = mkBtn(DIAG_ACTION_LABELS[d.action], 'btn btn-primary btn-xs', () => {
            runSetupAction(d.action, actBtn, false).catch((e) => toast(e.message, 'err'));
          });
          fix.appendChild(actBtn);
        }
        row.appendChild(fix);
      }
      list.appendChild(row);
    }
  }

  function renderOverview(ov) {
    state.overview = ov;
    if (ov.version) $('brand-ver').textContent = `light-docker-manager v${ov.version}`;

    const sel = $('distro-select');
    const distros = ov.distros || [];
    const distroKey = distros.map((d) => d.name).join('\0');
    if (distroKey !== state.lastDistroKey || sel.options.length === 0) {
      state.lastDistroKey = distroKey;
      sel.innerHTML = '';
      if (distros.length === 0) {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = '未安装 WSL 发行版';
        sel.appendChild(opt);
      } else {
        for (const d of distros) {
          const opt = document.createElement('option');
          opt.value = d.name;
          opt.textContent = d.name;
          sel.appendChild(opt);
        }
      }
    }
    if (document.activeElement !== sel) {
      sel.value = ov.selectedDistro || '';
    }

    const running = ov.wslState === 'Running';
    $('wsl-dot').className = `status-dot ${running ? 'ok' : 'warn'}`;
    $('wsl-state-text').textContent = running ? '运行中' : (ov.wslState === 'NotFound' ? '未安装' : ov.wslState);
    $('wsl-sub-text').textContent = ov.dockerRunning
      ? (ov.dockerVersion ? `Docker ${ov.dockerVersion}` : 'Docker 运行中')
      : (running ? '等待 Docker' : '零内存占用');
    $('sidebar-mgr-mem').textContent = `${ov.managerMb} MB`;

    const powerBtn = $('btn-wsl-power');
    if (!powerBtn.disabled) {
      powerBtn.textContent = running ? '休眠' : '启动';
      powerBtn.className = running ? 'btn btn-secondary btn-sm' : 'btn btn-primary btn-sm';
      powerBtn.dataset.tip = running ? '休眠并释放内存' : '启动 WSL';
      powerBtn.disabled = !ov.selectedDistro;
    }

    const limitGB = (ov.wslConfig && ov.wslConfig.memoryGb) || (ov.hostHw && ov.hostHw.totalRamGb ? Math.max(4, Math.floor(ov.hostHw.totalRamGb / 2)) : 0);
    const vmmemGBNum = (ov.vmmemMb || 0) / 1024;
    const vmmemGB = vmmemGBNum.toFixed(2);
    $('top-mem').textContent = running ? (limitGB ? `${vmmemGB} / ${limitGB} GB` : `${vmmemGB} GB`) : '0 GB';
    const memPct = running && limitGB > 0 ? (vmmemGBNum / limitGB) * 100 : 0;
    setMeterPercent('mem-meter-bar', memPct);
    $('mem-sub-text').textContent = ov.linuxMem
      ? `缓存 ${ov.linuxMem.buffCacheMb} MB`
      : '未占用';

    $('top-disk').textContent = ov.vhdxSizeGb > 0 ? `${ov.vhdxSizeGb} GB` : '--';
    $('disk-sub-text').textContent = ov.driveRoot ? `${ov.driveRoot.replace('\\', '')} 剩余 ${ov.driveFreeGb} GB` : '--';
    if ($('env-warn-dot')) {
      $('env-warn-dot').hidden = !((ov.diagnostics || []).some((d) => d.status !== 'ok'));
    }

    if ($('storage-vhdx-path')) {
      $('storage-vhdx-path').textContent = ov.vhdxPath || ov.basePath || '--';
    }
    if ($('storage-wslcfg-path')) {
      $('storage-wslcfg-path').textContent = ov.wslConfigPath || '%USERPROFILE%\\.wslconfig';
    }

    if (ov.gpu) {
      $('chip-gpu').hidden = false;
      const shortGpu = ov.gpu.name.replace('NVIDIA GeForce ', '').replace(' Laptop GPU', '');
      $('top-gpu').textContent = `${shortGpu} · ${ov.gpu.tempC}°C`;
      const gpuPct = ov.gpu.memTotalMb > 0 ? (ov.gpu.memUsedMb / ov.gpu.memTotalMb) * 100 : 0;
      setMeterPercent('gpu-meter-bar', gpuPct);
      $('gpu-sub-text').textContent = `${ov.gpu.memUsedMb} / ${ov.gpu.memTotalMb} MB · ${ov.gpu.utilPct}%`;
    } else {
      $('chip-gpu').hidden = true;
    }

    updateNavBadge('nav-count-containers', ov.containerCount || 0);
    updateNavBadge('nav-count-images', ov.imageCount || 0);

    if (ov.appConfig) {
      $('compose-roots-label').textContent = (ov.appConfig.composeRoots || ['~/docker']).join(' · ');
      $('backup-root-label').textContent = ov.appConfig.backupDir || '--';
    }

    if ($('settings-backdrop').hidden) {
      if (ov.appConfig) {
        $('cfg-backup-dir').value = ov.appConfig.backupDir || '';
        $('cfg-compose-roots').value = (ov.appConfig.composeRoots || ['~/docker']).join('\n');
        if ($('cfg-auto-exit')) $('cfg-auto-exit').value = String(ov.appConfig.autoExitMinutes || 0);
        if ($('cfg-auto-sleep')) $('cfg-auto-sleep').value = String(ov.appConfig.autoSleepMinutes || 0);
      }
      $('cfg-file-path').textContent = ov.configPath || '--';
      $('wslcfg-file-path').textContent = '重启 WSL 后生效';
      if (ov.hostHw) {
        $('cfg-memory').max = ov.hostHw.maxWslMemGb;
        $('lbl-mem-max').textContent = `内存上限 (最大 ${ov.hostHw.maxWslMemGb} GB)`;
        $('cfg-processors').max = ov.hostHw.logicalCpus;
        $('lbl-cpu-max').textContent = `CPU 核心 (最大 ${ov.hostHw.logicalCpus} 核)`;
      }
      if (ov.wslConfig) {
        $('cfg-memory').value = ov.wslConfig.memoryGb;
        $('cfg-processors').value = ov.wslConfig.processors;
        $('cfg-swap').value = ov.wslConfig.swapGb;
        $('cfg-reclaim').value = ov.wslConfig.autoMemoryReclaim;
        $('cfg-localhost').checked = ov.wslConfig.localhostForwarding;
        $('cfg-autoproxy').checked = ov.wslConfig.autoProxy;
      }
    }

    renderDiagnostics(ov.diagnostics);
    if (!ov.dockerRunning) {
      state.statsWarmupDone = false;
      if (state.statsWarmupTimer) {
        clearTimeout(state.statsWarmupTimer);
        state.statsWarmupTimer = null;
      }
    }
  }

  function renderContainers(list) {
    state.containers = list || [];
    const runTotal = state.containers.reduce((acc, c) => acc + (c.state === 'running' ? 1 : 0), 0);
    if ($('cnt-filter-all')) $('cnt-filter-all').textContent = String(state.containers.length);
    if ($('cnt-filter-running')) $('cnt-filter-running').textContent = String(runTotal);
    if ($('cnt-filter-stopped')) $('cnt-filter-stopped').textContent = String(state.containers.length - runTotal);
    const q = state.containerSearch.trim().toLowerCase();
    const filtered = state.containers.filter((c) => {
      const isRun = c.state === 'running';
      if (state.containerFilter === 'running' && !isRun) return false;
      if (state.containerFilter === 'stopped' && isRun) return false;
      if (q && !c.name.toLowerCase().includes(q) && !c.image.toLowerCase().includes(q) && !(c.project || '').toLowerCase().includes(q)) return false;
      return true;
    });

    const needsStatsWarmup = state.containers.some((c) => c.state === 'running' && !c.cpuPerc);
    if (needsStatsWarmup && !state.statsWarmupDone && !state.statsWarmupTimer && !document.hidden && state.view === 'containers') {
      state.statsWarmupDone = true;
      state.statsWarmupTimer = setTimeout(() => {
        state.statsWarmupTimer = null;
        if (!document.hidden && state.view === 'containers' && state.overview?.dockerRunning) {
          api('/api/containers').then(renderContainers).catch(() => {});
        }
      }, 1800);
    }

    const wslRunning = state.overview?.wslState === 'Running';
    const hasDistro = Boolean(state.overview?.selectedDistro);
    const dockerRunning = Boolean(state.overview?.dockerRunning);
    const sig = JSON.stringify([state.containerFilter, q, wslRunning, hasDistro, dockerRunning, filtered]);
    if (sig === state.sigContainers) return;
    state.sigContainers = sig;

    const tb = $('containers-tbody');
    tb.innerHTML = '';
    const emptyEl = $('containers-empty');
    emptyEl.hidden = filtered.length > 0;
    if (!filtered.length) {
      emptyEl.innerHTML = '';
      const box = document.createElement('div');
      box.className = 'guide-empty';
      const title = document.createElement('div');
      title.className = 'guide-title';
      const desc = document.createElement('div');
      desc.className = 'guide-desc';
      const acts = document.createElement('div');
      acts.className = 'guide-actions';

      if (!hasDistro) {
        title.textContent = '未检测到 WSL 发行版';
        acts.appendChild(mkBtn('安装环境', 'btn btn-primary btn-sm', () => openSettingsDrawer('setup')));
      } else if (!wslRunning) {
        title.textContent = `${state.overview.selectedDistro} 已休眠`;
        acts.appendChild(mkBtn('启动', 'btn btn-primary btn-sm', () => $('btn-wsl-power').click()));
        acts.appendChild(mkBtn('设置', 'btn btn-secondary btn-sm', () => openSettingsDrawer('setup')));
      } else if (!dockerRunning) {
        title.textContent = 'Docker 未就绪';
        acts.appendChild(mkBtn('环境检测', 'btn btn-primary btn-sm', () => openSettingsDrawer('setup')));
      } else if (q || state.containerFilter !== 'all') {
        title.textContent = '无匹配容器';
        acts.appendChild(mkBtn('重置', 'btn btn-secondary btn-sm', () => {
          state.containerFilter = 'all';
          state.containerSearch = '';
          $('container-search').value = '';
          document.querySelectorAll('#container-filter .seg').forEach((b) => b.classList.toggle('active', b.dataset.filter === 'all'));
          renderContainers(state.containers);
        }));
      } else {
        title.textContent = '暂无容器';
        acts.appendChild(mkBtn('+ 运行容器', 'btn btn-primary btn-sm', () => openRunContainerModal('')));
        acts.appendChild(mkBtn('镜像源', 'btn btn-secondary btn-sm', () => openSettingsDrawer('mirrors')));
      }
      box.append(title, acts);
      emptyEl.appendChild(box);
    }

    for (const c of filtered) {
      const isRun = c.state === 'running';
      const tr = document.createElement('tr');

      // 1. Container + Image
      const tdName = document.createElement('td');
      const wrap = document.createElement('div');
      wrap.className = 'entity-cell';
      const dot = document.createElement('span');
      dot.className = `status-dot entity-dot ${isRun ? 'ok' : ''}`;
      const text = document.createElement('div');
      text.className = 'entity-text';
      const titleRow = document.createElement('div');
      titleRow.className = 'entity-title-row';
      const nMain = document.createElement('span');
      nMain.className = 'name-main';
      nMain.textContent = c.name;
      titleRow.appendChild(nMain);
      if (c.project) {
        const badge = document.createElement('span');
        badge.className = 'neutral-badge';
        badge.textContent = c.project;
        titleRow.appendChild(badge);
      }
      const nSub = document.createElement('div');
      nSub.className = 'name-sub mono';
      nSub.title = c.image;
      nSub.textContent = shortImageName(c.image);
      text.append(titleRow, nSub);
      wrap.append(dot, text);
      tdName.appendChild(wrap);

      // 2. Status + Resources
      const tdStat = document.createElement('td');
      const stMain = document.createElement('div');
      stMain.className = `state-inline ${isRun ? 'ok' : ''}`;
      stMain.textContent = c.status;
      tdStat.appendChild(stMain);
      if (isRun && c.cpuPerc) {
        const memShort = c.memUse.split('/')[0].trim();
        const resSub = document.createElement('div');
        resSub.className = 'resource-sub mono';
        resSub.textContent = `CPU ${c.cpuPerc} · ${memShort}`;
        resSub.title = `CPU ${c.cpuPerc}｜内存 ${c.memUse}`;
        tdStat.appendChild(resSub);
      }

      // 3. Ports
      const tdPorts = document.createElement('td');
      const pRow = document.createElement('div');
      pRow.className = 'port-row';
      for (const p of c.ports || []) {
        const portOnly = String(p.display || '').split('/')[0];
        const safeHttp = Boolean(p.isHttp && p.url && (p.url.startsWith('http://') || p.url.startsWith('https://')));
        if (safeHttp) {
          const a = document.createElement('a');
          a.className = 'port-pill web mono';
          a.href = p.url;
          a.target = '_blank';
          a.rel = 'noopener noreferrer';
          a.title = `在浏览器打开 ${p.url}`;
          setPillIconLabel(a, ICO.ext, portOnly);
          pRow.appendChild(a);
        } else {
          const b = document.createElement('button');
          b.type = 'button';
          b.className = 'port-pill mono';
          b.title = `点击复制 ${p.copyVal}`;
          setPillIconLabel(b, ICO.copy, portOnly);
          b.addEventListener('click', () => {
            navigator.clipboard?.writeText(p.copyVal);
            b.classList.add('copied');
            setPillIconLabel(b, ICO.check, '已复制');
            setTimeout(() => {
              b.classList.remove('copied');
              setPillIconLabel(b, ICO.copy, portOnly);
            }, 1200);
          });
          pRow.appendChild(b);
        }
      }
      if (!(c.ports && c.ports.length)) {
        pRow.textContent = '--';
        pRow.className = 'cell-muted';
      }
      tdPorts.appendChild(pRow);

      // 4. Actions (1-click accessible)
      const tdAct = document.createElement('td');
      tdAct.className = 'col-act';
      const act = document.createElement('div');
      act.className = 'row-actions';

      if (isRun) {
        const stopBtn = mkBtn('停止', 'btn btn-secondary btn-xs', () => withBtnBusy(stopBtn, () => doContainerAction(c.name, 'stop')));
        stopBtn.title = '停止';
        const restartBtn = mkBtn('重启', 'btn btn-quiet btn-xs', () => withBtnBusy(restartBtn, () => doContainerAction(c.name, 'restart')));
        restartBtn.title = '重启';
        act.append(stopBtn, restartBtn);
      } else {
        const startBtn = mkBtn('启动', 'btn btn-primary btn-xs', () => withBtnBusy(startBtn, () => doContainerAction(c.name, 'start')));
        startBtn.title = '启动';
        act.appendChild(startBtn);
      }

      const logBtn = mkBtn('日志', 'btn btn-quiet btn-xs', () => openLogsDrawer(c.name));
      logBtn.title = '查看日志';
      act.appendChild(logBtn);
      if (isRun) {
        const shellBtn = mkBtn('终端', 'btn btn-quiet btn-xs', () => doContainerAction(c.name, 'shell'));
        shellBtn.title = '打开容器终端 (docker exec)';
        act.appendChild(shellBtn);
      }

      const delBtn = mkIconBtn(ICO.trash, '删除容器', () => confirmDo(
        '删除容器',
        `确认删除 "${c.name}"？（不会删除镜像与命名卷）`,
        () => doContainerRemove(c.name, isRun)
      ));
      delBtn.classList.add('icon-btn-sm', 'danger-hover');
      act.appendChild(delBtn);

      tdAct.appendChild(act);
      tr.append(tdName, tdStat, tdPorts, tdAct);
      tb.appendChild(tr);
    }
    if (state.compose.length > 0) {
      renderCompose(state.compose);
    }
  }

  function matchProjectContainers(p) {
    const names = [p.composeName, p.name].filter(Boolean);
    const exact = new Set(names);
    const lower = new Set(names.map((n) => String(n).toLowerCase()));
    return (state.containers || []).filter((c) => c.project && (exact.has(c.project) || lower.has(String(c.project).toLowerCase())));
  }

  function collectProjectEndpoints(matched) {
    const seen = new Set();
    const out = [];
    for (const c of matched) {
      if (c.state !== 'running') continue;
      for (const port of c.ports || []) {
        const key = port.isHttp && port.url ? port.url : port.copyVal;
        if (!key || seen.has(key)) continue;
        seen.add(key);
        out.push(port);
      }
    }
    return out;
  }

  function buildPortPill(p) {
    const portOnly = String(p.display || '').split('/')[0];
    const safeHttp = Boolean(p.isHttp && p.url && (p.url.startsWith('http://') || p.url.startsWith('https://')));
    if (safeHttp) {
      const a = document.createElement('a');
      a.className = 'port-pill web mono';
      a.href = p.url;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.title = `在浏览器打开 ${p.url}`;
      setPillIconLabel(a, ICO.ext, portOnly);
      return a;
    }
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'port-pill mono';
    b.title = `点击复制 ${p.copyVal}`;
    setPillIconLabel(b, ICO.copy, portOnly);
    b.addEventListener('click', () => {
      navigator.clipboard?.writeText(p.copyVal);
      b.classList.add('copied');
      setPillIconLabel(b, ICO.check, '已复制');
      setTimeout(() => {
        b.classList.remove('copied');
        setPillIconLabel(b, ICO.copy, portOnly);
      }, 1200);
    });
    return b;
  }

  function renderCompose(list) {
    state.compose = list || [];
    updateNavBadge('nav-count-compose', state.compose.length);
    const metaByProject = state.compose.map((p) => {
      const matched = matchProjectContainers(p);
      return { count: matched.length, endpoints: collectProjectEndpoints(matched) };
    });
    const sig = JSON.stringify({ compose: state.compose, meta: metaByProject });
    if (sig === state.sigCompose) return;
    state.sigCompose = sig;

    const listEl = $('compose-list');
    listEl.innerHTML = '';
    $('compose-empty').hidden = state.compose.length > 0;

    state.compose.forEach((p, idx) => {
      const meta = metaByProject[idx];
      const row = document.createElement('div');
      row.className = 'stack-row';

      const info = document.createElement('div');
      info.className = 'stack-info';
      const dot = document.createElement('span');
      dot.className = `status-dot entity-dot ${p.running ? 'ok' : ''}`;
      const text = document.createElement('div');
      text.className = 'entity-text';

      const titleRow = document.createElement('div');
      titleRow.className = 'entity-title-row';
      const nMain = document.createElement('span');
      nMain.className = 'name-main';
      nMain.textContent = p.name;
      const st = document.createElement('span');
      st.className = `state-inline ${p.running ? 'ok' : ''}`;
      st.textContent = p.running ? '运行中' : '已停止';
      titleRow.append(nMain, st);
      if (p.external) {
        const ext = document.createElement('span');
        ext.className = 'neutral-badge';
        ext.textContent = '外部项目';
        titleRow.appendChild(ext);
      } else if (p.hasEnv) {
        const envBadge = document.createElement('span');
        envBadge.className = 'neutral-badge mono';
        envBadge.textContent = '.env';
        titleRow.appendChild(envBadge);
      }

      const pathSub = document.createElement('div');
      pathSub.className = 'name-sub mono';
      pathSub.textContent = p.external
        ? (p.fullPath || p.root)
        : `${p.root}/${p.name}/${p.composeFile}`;

      text.append(titleRow, pathSub);
      if (meta.endpoints.length > 0) {
        const epRow = document.createElement('div');
        epRow.className = 'stack-endpoints';
        for (const ep of meta.endpoints.slice(0, 6)) {
          epRow.appendChild(buildPortPill(ep));
        }
        if (meta.endpoints.length > 6) {
          const more = document.createElement('span');
          more.className = 'neutral-badge mono';
          more.textContent = `+${meta.endpoints.length - 6}`;
          epRow.appendChild(more);
        }
        text.appendChild(epRow);
      }
      info.append(dot, text);

      const act = document.createElement('div');
      act.className = 'row-actions';
      if (p.running) {
        act.appendChild(mkBtn('停止', 'btn btn-secondary btn-xs', () => runTaskStream(`Compose 停止: ${p.name}`, `/api/compose/${encodeURIComponent(p.id)}/stream/down`)));
      } else {
        act.appendChild(mkBtn('启动', 'btn btn-primary btn-xs', () => runTaskStream(`Compose 启动: ${p.name}`, `/api/compose/${encodeURIComponent(p.id)}/stream/up`)));
      }
      act.appendChild(mkBtn('重启', 'btn btn-quiet btn-xs', () => runTaskStream(`Compose 重启: ${p.name}`, `/api/compose/${encodeURIComponent(p.id)}/stream/restart`)));
      act.appendChild(mkBtn('拉取', 'btn btn-quiet btn-xs', () => runTaskStream(`Compose 拉取: ${p.name}`, `/api/compose/${encodeURIComponent(p.id)}/stream/pull`)));
      if (meta.count > 0) {
        act.appendChild(mkBtn(`容器 (${meta.count})`, 'btn btn-quiet btn-xs', () => {
          state.containerFilter = 'all';
          state.containerSearch = p.composeName || p.name;
          $('container-search').value = state.containerSearch;
          document.querySelectorAll('#container-filter .seg').forEach((b) => b.classList.toggle('active', b.dataset.filter === 'all'));
          renderContainers(state.containers);
          switchView('containers');
        }));
      }
      act.appendChild(mkBtn(p.external ? '查看' : '配置', 'btn btn-quiet btn-xs', () => openComposeEditor(p.id)));

      row.append(info, act);
      listEl.appendChild(row);
    });
  }

  function renderImages(imgs) {
    state.images = imgs || [];
    updateNavBadge('nav-count-images', state.images.length);
    const usedCount = state.images.reduce((acc, im) => acc + (im.inUse ? 1 : 0), 0);
    if ($('cnt-img-all')) $('cnt-img-all').textContent = String(state.images.length);
    if ($('cnt-img-used')) $('cnt-img-used').textContent = String(usedCount);
    if ($('cnt-img-unused')) $('cnt-img-unused').textContent = String(state.images.length - usedCount);

    const q = state.imageSearch.trim().toLowerCase();
    const filtered = state.images.filter((im) => {
      if (state.imageFilter === 'used' && !im.inUse) return false;
      if (state.imageFilter === 'unused' && im.inUse) return false;
      if (q && !im.repository.toLowerCase().includes(q) && !im.tag.toLowerCase().includes(q) && !im.id.toLowerCase().includes(q)) return false;
      return true;
    });
    const sig = JSON.stringify([state.imageFilter, q, state.images]);
    if (sig === state.sigImages) return;
    state.sigImages = sig;

    const imgBody = $('images-tbody');
    imgBody.innerHTML = '';
    const imgEmpty = $('images-empty');
    imgEmpty.hidden = filtered.length > 0;
    imgEmpty.textContent = (q || state.imageFilter !== 'all') && state.images.length ? '无匹配镜像' : '暂无镜像';
    const imgSel = $('export-image-select');
    const prevImg = imgSel.value;
    imgSel.innerHTML = '';

    for (const im of state.images) {
      const refAll = im.repository !== '<none>' && im.tag !== '<none>' ? `${im.repository}:${im.tag}` : im.id;
      const opt = document.createElement('option');
      opt.value = refAll;
      opt.textContent = `${shortImageName(refAll)} (${im.size})`;
      imgSel.appendChild(opt);
    }

    for (const im of filtered) {
      const ref = im.repository !== '<none>' && im.tag !== '<none>' ? `${im.repository}:${im.tag}` : im.id;

      const tr = document.createElement('tr');
      const tdRepo = document.createElement('td');
      tdRepo.className = 'name-main mono';
      tdRepo.title = im.repository;
      tdRepo.textContent = shortImageName(im.repository);

      const tdTag = document.createElement('td');
      tdTag.className = 'cell-muted mono';
      tdTag.textContent = im.tag;

      const tdSize = document.createElement('td');
      tdSize.className = 'cell-muted mono';
      tdSize.textContent = im.size;

      const tdUse = document.createElement('td');
      const st = document.createElement('span');
      st.className = `state-inline ${im.inUse ? 'ok' : ''}`;
      const dot = document.createElement('span');
      dot.className = `status-dot ${im.inUse ? 'ok' : ''}`;
      const lbl = document.createElement('span');
      lbl.textContent = im.inUse ? '使用中' : '空闲';
      st.append(dot, lbl);
      tdUse.appendChild(st);

      const tdAct = document.createElement('td');
      tdAct.className = 'col-act';
      const wrap = document.createElement('div');
      wrap.className = 'row-actions';
      if (im.repository !== '<none>' && im.tag !== '<none>') {
        const runBtn = mkBtn('运行', 'btn btn-secondary btn-xs', () => openRunContainerModal(ref));
        runBtn.title = '以此镜像创建容器';
        wrap.appendChild(runBtn);
      }
      wrap.appendChild(mkBtn('导出', 'btn btn-quiet btn-xs', () => startExportImage(ref)));
      const delBtn = mkIconBtn(ICO.trash, '删除镜像', () => confirmDo(
        '删除镜像',
        `确认删除镜像 "${ref}"？`,
        async () => {
          await api(`/api/images?ref=${encodeURIComponent(ref)}`, { method: 'DELETE' });
          toast('镜像已删除');
          refreshAll();
        }
      ));
      delBtn.classList.add('icon-btn-sm', 'danger-hover');
      wrap.appendChild(delBtn);
      tdAct.appendChild(wrap);
      tr.append(tdRepo, tdTag, tdSize, tdUse, tdAct);
      imgBody.appendChild(tr);
    }
    if (prevImg) imgSel.value = prevImg;
  }

  function renderVolumes(vols) {
    state.volumes = vols || [];
    updateNavBadge('nav-count-volumes', state.volumes.length);
    const usedCount = state.volumes.reduce((acc, v) => acc + (v.links > 0 ? 1 : 0), 0);
    if ($('cnt-vol-all')) $('cnt-vol-all').textContent = String(state.volumes.length);
    if ($('cnt-vol-used')) $('cnt-vol-used').textContent = String(usedCount);
    if ($('cnt-vol-unused')) $('cnt-vol-unused').textContent = String(state.volumes.length - usedCount);

    const q = state.volumeSearch.trim().toLowerCase();
    const filtered = state.volumes.filter((v) => {
      if (state.volumeFilter === 'used' && v.links <= 0) return false;
      if (state.volumeFilter === 'unused' && v.links > 0) return false;
      if (q && !v.name.toLowerCase().includes(q)) return false;
      return true;
    });
    const sig = JSON.stringify([state.volumeFilter, q, state.volumes]);
    if (sig === state.sigVolumes) return;
    state.sigVolumes = sig;

    const volBody = $('volumes-tbody');
    volBody.innerHTML = '';
    const volEmpty = $('volumes-empty');
    volEmpty.hidden = filtered.length > 0;
    volEmpty.textContent = (q || state.volumeFilter !== 'all') && state.volumes.length ? '无匹配数据卷' : '暂无数据卷';
    const volSel = $('export-volume-select');
    const prevVol = volSel.value;
    volSel.innerHTML = '';

    for (const v of state.volumes) {
      const opt = document.createElement('option');
      opt.value = v.name;
      opt.textContent = `${v.name}${v.size ? ` (${v.size})` : ''}`;
      volSel.appendChild(opt);
    }

    for (const v of filtered) {
      const tr = document.createElement('tr');
      const tdName = document.createElement('td');
      tdName.className = 'name-main mono';
      tdName.textContent = v.name;

      const tdSize = document.createElement('td');
      tdSize.className = 'cell-muted mono';
      tdSize.textContent = v.size || '--';

      const tdLinks = document.createElement('td');
      const st = document.createElement('span');
      st.className = `state-inline ${v.links > 0 ? 'ok' : ''}`;
      const dot = document.createElement('span');
      dot.className = `status-dot ${v.links > 0 ? 'ok' : ''}`;
      const lbl = document.createElement('span');
      lbl.textContent = v.links > 0 ? `${v.links} 个容器` : '空闲';
      st.append(dot, lbl);
      tdLinks.appendChild(st);

      const tdAct = document.createElement('td');
      tdAct.className = 'col-act';
      const wrap = document.createElement('div');
      wrap.className = 'row-actions';
      wrap.appendChild(mkBtn('导出', 'btn btn-quiet btn-xs', () => startExportVolume(v.name)));
      const delBtn = mkIconBtn(ICO.trash, '删除数据卷', () => confirmDo(
        '删除数据卷',
        `确认永久删除数据卷 "${v.name}"？内部数据不可恢复。`,
        async () => {
          await api(`/api/volumes/${encodeURIComponent(v.name)}`, { method: 'DELETE' });
          toast('数据卷已删除');
          refreshAll();
        }
      ));
      delBtn.classList.add('icon-btn-sm', 'danger-hover');
      wrap.appendChild(delBtn);
      tdAct.appendChild(wrap);
      tr.append(tdName, tdSize, tdLinks, tdAct);
      volBody.appendChild(tr);
    }
    if (prevVol) volSel.value = prevVol;
  }

  function renderBackups(b) {
    const firstLoad = !state.backups;
    state.backups = b;
    $('backup-root-label').textContent = b.root || '--';
    const imgCount = b.images?.length || 0;
    const volCount = b.volumes?.length || 0;
    updateNavBadge('nav-count-backups', imgCount + volCount);
    if ($('cnt-bak-images')) $('cnt-bak-images').textContent = String(imgCount);
    if ($('cnt-bak-volumes')) $('cnt-bak-volumes').textContent = String(volCount);
    if (firstLoad && imgCount === 0 && volCount > 0) {
      state.backupKind = 'volumes';
      document.querySelectorAll('#backup-filter .seg').forEach((btn) => btn.classList.toggle('active', btn.dataset.bkind === 'volumes'));
    }

    const kind = state.backupKind;
    const items = (kind === 'volumes' ? b.volumes : b.images) || [];
    const sig = JSON.stringify([kind, b]);
    if (sig === state.sigBackups) return;
    state.sigBackups = sig;

    const tb = $('backups-tbody');
    tb.innerHTML = '';
    $('backups-empty').hidden = items.length > 0;
    for (const it of items) {
      const tr = document.createElement('tr');
      const tdN = document.createElement('td');
      tdN.className = 'name-main mono';
      tdN.textContent = it.name;

      const tdS = document.createElement('td');
      tdS.className = 'cell-muted mono';
      tdS.textContent = it.size;

      const tdT = document.createElement('td');
      tdT.className = 'cell-muted mono';
      tdT.textContent = it.modTime;

      const tdA = document.createElement('td');
      tdA.className = 'col-act';
      const wrap = document.createElement('div');
      wrap.className = 'row-actions';
      wrap.appendChild(mkBtn('恢复', 'btn btn-secondary btn-xs', () => {
        if (kind === 'images') {
          confirmDo(
            '导入镜像归档',
            `确认将 "${it.name}" (${it.size}) 导入到本地 Docker？（同名标签镜像将被覆盖）`,
            () => runTaskStream(`恢复镜像: ${it.name}`, '/api/backups/restore-image/stream', { file: it.name })
          );
        } else {
          openRestoreVolumeModal(it.name);
        }
      }));
      const delBtn = mkIconBtn(ICO.trash, '删除归档', () => confirmDo(
        '删除归档',
        `确认删除备份文件 "${it.name}" (${it.size})？`,
        async () => {
          await api(`/api/backups/${kind}/${encodeURIComponent(it.name)}`, { method: 'DELETE' });
          toast('备份已删除');
          refreshAll();
        }
      ));
      delBtn.classList.add('icon-btn-sm', 'danger-hover');
      wrap.appendChild(delBtn);
      tdA.appendChild(wrap);
      tr.append(tdN, tdS, tdT, tdA);
      tb.appendChild(tr);
    }
  }

  function setPillIconLabel(el, iconSvg, label) {
    el.innerHTML = iconSvg;
    const span = document.createElement('span');
    span.textContent = label;
    el.appendChild(span);
  }

  function mkBtn(label, cls, onClick) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = cls;
    b.textContent = label;
    b.addEventListener('click', onClick);
    return b;
  }

  function mkIconBtn(svg, title, onClick) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'icon-btn';
    b.title = title;
    b.setAttribute('aria-label', title);
    b.innerHTML = svg;
    b.addEventListener('click', onClick);
    return b;
  }

  async function doContainerAction(name, action) {
    try {
      await api(`/api/containers/${encodeURIComponent(name)}/${action}`, { method: 'POST' });
      if (action === 'shell') {
        toast(`已打开 ${name} 终端`);
      } else {
        toast(`${name} 已${action === 'start' ? '启动' : action === 'stop' ? '停止' : '重启'}`);
        refreshAll();
      }
    } catch (e) { toast(e.message, 'err'); }
  }

  async function doContainerRemove(name, force) {
    try {
      await api(`/api/containers/${encodeURIComponent(name)}?force=${force ? 'true' : 'false'}`, { method: 'DELETE' });
      toast(`已删除 ${name}`);
      refreshAll();
    } catch (e) { toast(e.message, 'err'); }
  }

  async function readSSEStream(resp, onEvent) {
    if (!resp.body) return;
    const reader = resp.body.getReader();
    const decoder = new TextDecoder('utf-8');
    let buf = '';
    const dispatch = (rawBlock) => {
      const lines = rawBlock.split('\n');
      let evName = 'message';
      const dataLines = [];
      for (const ln of lines) {
        if (ln.startsWith('event:')) {
          evName = ln.slice(6).trim();
        } else if (ln.startsWith('data:')) {
          dataLines.push(ln.slice(5).replace(/^ /, ''));
        }
      }
      if (dataLines.length) {
        onEvent(evName, dataLines.join('\n'));
      }
    };
    while (true) {
      const { value, done } = await reader.read();
      if (value) {
        buf += decoder.decode(value, { stream: !done }).replace(/\r\n/g, '\n');
        let idx;
        while ((idx = buf.indexOf('\n\n')) !== -1) {
          const block = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          if (block.trim()) dispatch(block);
        }
      }
      if (done) {
        if (buf.trim()) dispatch(buf);
        break;
      }
    }
  }

  function scheduleTaskRender() {
    if (state.taskRafId) return;
    state.taskRafId = requestAnimationFrame(() => {
      state.taskRafId = 0;
      const body = $('task-console-body');
      const nearBottom = (body.scrollHeight - body.scrollTop - body.clientHeight) < 48;
      body.textContent = state.taskLines.join('\n') + (state.taskLines.length ? '\n' : '');
      if (nearBottom) body.scrollTop = body.scrollHeight;
    });
  }

  function syncTaskPill() {
    const pill = $('btn-task-pill');
    if (!pill) return;
    const show = Boolean(state.taskAbort && $('task-console').hidden);
    pill.hidden = !show;
    if (show && $('task-pill-text')) {
      $('task-pill-text').textContent = $('task-console-title').textContent || '任务进行中';
    }
  }

  async function runTaskStream(title, url, payload = {}) {
    if (state.taskAbort) {
      $('task-console').hidden = false;
      syncTaskPill();
      toast('当前有任务正在执行，请等待完成或先中止当前任务', 'err');
      return;
    }
    const ac = new AbortController();
    state.taskAbort = ac;

    $('task-console').hidden = false;
    $('task-spinner').hidden = false;
    $('btn-cancel-task').hidden = false;
    $('task-console-title').textContent = title;
    syncTaskPill();
    state.taskLines = [];
    if (state.taskRafId) {
      cancelAnimationFrame(state.taskRafId);
      state.taskRafId = 0;
    }
    const body = $('task-console-body');
    body.textContent = '';

    const appendTaskLine = (ln) => {
      state.taskLines.push(ln);
      if (state.taskLines.length > 2400) {
        state.taskLines = state.taskLines.slice(-2000);
      }
      scheduleTaskRender();
    };

    try {
      const resp = await fetch(url, {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(payload),
        signal: ac.signal,
      });
      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        if (resp.status === 401) showAuthPrompt(errData.tokenFile);
        const msg = errData.error || `请求失败 (${resp.status})`;
        appendTaskLine(msg);
        toast(msg, 'err');
        return;
      }
      if (!resp.body) {
        toast(`${title} 未返回流内容`, 'err');
        return;
      }

      await readSSEStream(resp, (evName, data) => {
        if (evName === 'line') {
          appendTaskLine(data);
        } else if (evName === 'done') {
          $('task-spinner').hidden = true;
          let ok = true;
          try { ok = JSON.parse(data).ok; } catch {}
          toast(ok ? `${title} 完成` : `${title} 失败`, ok ? 'ok' : 'err');
          refreshAll(true);
        }
      });
    } catch (err) {
      if (err && err.name === 'AbortError') return;
      const msg = (err && err.message) || '流式请求中断';
      appendTaskLine(msg);
      toast(msg, 'err');
    } finally {
      if (state.taskRafId) {
        cancelAnimationFrame(state.taskRafId);
        state.taskRafId = 0;
        body.textContent = state.taskLines.join('\n') + (state.taskLines.length ? '\n' : '');
        body.scrollTop = body.scrollHeight;
      }
      if (state.taskAbort === ac) {
        state.taskAbort = null;
        $('task-spinner').hidden = true;
        $('btn-cancel-task').hidden = true;
        syncTaskPill();
      }
    }
  }

  function openLogsDrawer(id) {
    state.currentLogId = id;
    $('logs-title').textContent = `${id} 日志`;
    $('logs-backdrop').hidden = false;
    loadLogs();
  }

  function closeLogsDrawer() {
    if (state.logAbort) {
      state.logAbort.abort();
      state.logAbort = null;
    }
    if (state.logRafId) {
      cancelAnimationFrame(state.logRafId);
      state.logRafId = 0;
    }
    $('logs-backdrop').hidden = true;
  }

  function renderFilteredLogs(forceBottom = false) {
    const pre = $('logs-pre');
    const nearBottom = forceBottom || (pre.scrollHeight - pre.scrollTop - pre.clientHeight) < 48;
    const kw = $('logs-filter').value.trim().toLowerCase();
    if (!kw && !state.logNeedsFullSync && state.logRenderedCount <= state.logLines.length) {
      if (state.logLines.length > state.logRenderedCount) {
        const chunk = state.logLines.slice(state.logRenderedCount).join('\n');
        const prefix = state.logRenderedCount > 0 ? '\n' : '';
        pre.appendChild(document.createTextNode(prefix + chunk));
        state.logRenderedCount = state.logLines.length;
      }
    } else {
      const lines = kw ? state.logLines.filter((ln) => ln.toLowerCase().includes(kw)) : state.logLines;
      pre.textContent = lines.join('\n');
      state.logRenderedCount = kw ? 0 : state.logLines.length;
      state.logNeedsFullSync = false;
    }
    if (nearBottom) {
      pre.scrollTop = pre.scrollHeight;
    }
  }

  function scheduleLogRender(forceBottom = false) {
    if (forceBottom) {
      if (state.logRafId) {
        cancelAnimationFrame(state.logRafId);
        state.logRafId = 0;
      }
      renderFilteredLogs(true);
      return;
    }
    if (state.logRafId) return;
    state.logRafId = requestAnimationFrame(() => {
      state.logRafId = 0;
      renderFilteredLogs(false);
    });
  }

  async function loadLogs() {
    if (state.logAbort) {
      state.logAbort.abort();
      state.logAbort = null;
    }
    if (state.logRafId) {
      cancelAnimationFrame(state.logRafId);
      state.logRafId = 0;
    }
    const id = state.currentLogId;
    if (!id) return;
    const tail = $('logs-tail').value;
    state.logLines = [];
    state.logRenderedCount = 0;
    state.logNeedsFullSync = true;
    renderFilteredLogs(true);

    if ($('logs-follow').checked) {
      const ac = new AbortController();
      state.logAbort = ac;
      try {
        const resp = await fetch(`/api/containers/${encodeURIComponent(id)}/logs/stream?tail=${encodeURIComponent(tail)}`, {
          method: 'GET',
          headers: authHeaders(),
          signal: ac.signal,
        });
        if (!resp.ok) {
          const errData = await resp.json().catch(() => ({}));
          if (resp.status === 401) showAuthPrompt(errData.tokenFile);
          throw new Error(errData.error || `日志连接失败 (${resp.status})`);
        }
        await readSSEStream(resp, (evName, data) => {
          if (evName === 'line') {
            state.logLines.push(data);
            if (state.logLines.length > 3600) {
              state.logLines = state.logLines.slice(-3000);
              state.logNeedsFullSync = true;
            }
            scheduleLogRender(false);
          }
        });
        if (state.logAbort === ac) {
          state.logAbort = null;
          state.logLines.push('[实时日志流已断开]');
          scheduleLogRender(false);
        }
      } catch (err) {
        if (err && err.name === 'AbortError') return;
        if (state.logAbort === ac) {
          state.logAbort = null;
          state.logLines.push(`[实时日志流已断开: ${err.message || '连接错误'}]`);
          scheduleLogRender(false);
        }
      }
    } else {
      try {
        const res = await api(`/api/containers/${encodeURIComponent(id)}/logs?tail=${tail}`);
        state.logLines = (res.logs || '').split('\n');
        state.logNeedsFullSync = true;
        renderFilteredLogs(true);
      } catch (e) { toast(e.message, 'err'); }
    }
  }

  async function openComposeEditor(projectId) {
    try {
      const res = await api(`/api/compose/${encodeURIComponent(projectId)}/file`);
      state.editorProjectId = projectId;
      state.editorReadOnly = !!res.external;
      $('editor-title').textContent = res.name || projectId;
      $('editor-path').textContent = res.path;
      $('yaml-textarea').value = res.content;
      $('yaml-textarea').readOnly = state.editorReadOnly;
      $('btn-save-yaml').hidden = state.editorReadOnly;
      $('btn-save-up-yaml').hidden = state.editorReadOnly;
      $('editor-status').textContent = state.editorReadOnly ? '外部项目只读（将其目录加入设置后可编辑）' : '';
      $('editor-backdrop').hidden = false;
    } catch (e) { toast(e.message, 'err'); }
  }

  async function saveEditorYAML(validateOnly, andStart = false) {
    const id = state.editorProjectId;
    if (!id) return;
    if (state.editorReadOnly && !validateOnly) {
      toast('外部 Compose 项目为只读', 'err');
      return;
    }
    try {
      const res = await api(`/api/compose/${encodeURIComponent(id)}/file`, {
        method: 'PUT',
        body: JSON.stringify({ content: $('yaml-textarea').value, validateOnly }),
      });
      $('editor-status').textContent = res.message || '成功';
      toast(res.message || '成功');
      if (andStart && !validateOnly) {
        $('editor-backdrop').hidden = true;
        runTaskStream(`Compose 启动: ${$('editor-title').textContent}`, `/api/compose/${encodeURIComponent(id)}/stream/up`);
      }
    } catch (e) {
      $('editor-status').textContent = e.message;
      toast(e.message, 'err');
    }
  }

  function updateRestoreVolumeWarn() {
    const target = $('restore-vol-target').value.trim();
    const existing = (state.volumes || []).find((v) => v.name === target);
    const el = $('restore-vol-warn');
    if (!target) {
      el.textContent = '请输入目标数据卷名称';
    } else if (existing) {
      el.textContent = existing.links > 0
        ? `警告：数据卷 "${target}" 已存在且正关联 ${existing.links} 个容器，恢复前将清空该卷现有内容并还原归档！建议先停止相关容器。`
        : `注意：数据卷 "${target}" 已存在，恢复前将清空该卷现有内容并还原归档。`;
    } else {
      el.textContent = `将创建新数据卷 "${target}" 并解压恢复归档内容。`;
    }
  }

  async function openRestoreVolumeModal(filename) {
    state.restoreVolumeFile = filename;
    if (!state.volumes.length && state.overview?.dockerRunning) {
      try {
        state.volumes = await api('/api/volumes');
      } catch {}
    }
    $('restore-vol-file').textContent = `归档文件: ${filename}`;
    $('restore-vol-target').value = filename.replace(/\.tar(\.gz)?$/, '');
    updateRestoreVolumeWarn();
    $('restore-vol-backdrop').hidden = false;
    $('restore-vol-target').focus();
  }

  function confirmDo(title, msg, fn) {
    state.confirmAction = fn;
    $('confirm-title').textContent = title;
    $('confirm-msg').textContent = msg;
    $('confirm-backdrop').hidden = false;
  }

  function switchSettingsTab(tab) {
    state.settingsTab = tab;
    document.querySelectorAll('#settings-tabs .seg').forEach((b) => b.classList.toggle('active', b.dataset.stab === tab));
    $('mirrors-form').hidden = tab !== 'mirrors';
    $('setup-panel').hidden = tab !== 'setup';
    $('paths-form').hidden = tab !== 'paths';
    $('wslconfig-form').hidden = tab !== 'wsl';
    if (tab === 'mirrors' || tab === 'setup') {
      loadSetupStatus();
    }
  }

  function recommendedWSLLocation(distroName) {
    const cleanName = (distroName || 'Ubuntu-24.04').trim().replace(/[^a-zA-Z0-9._-]/g, '');
    const dr = state.overview?.driveRoot || '';
    const drive = dr && !dr.toUpperCase().startsWith('C:') ? `${dr[0].toUpperCase()}:` : 'D:';
    return `${drive}\\WSL\\${cleanName || 'Ubuntu-24.04'}`;
  }

  function openSettingsDrawer(tab = 'setup') {
    state.settingsVisited = true;
    $('settings-backdrop').hidden = false;
    const dName = $('install-wsl-distro')?.value.trim() || 'Ubuntu-24.04';
    if ($('install-wsl-location')) {
      $('install-wsl-location').placeholder = `留空默认，或如 ${recommendedWSLLocation(dName)}`;
    }
    switchSettingsTab(tab);
  }

  function collectMirrorList(primaryVal, customText) {
    const out = [];
    const seen = new Set();
    const add = (raw) => {
      const s = String(raw || '').trim();
      if (!s || seen.has(s)) return;
      seen.add(s);
      out.push(s);
    };
    add(primaryVal);
    String(customText || '').split(/\r?\n/).forEach(add);
    return out;
  }

  async function triggerInstallDocker() {
    const mirrorSource = $('install-docker-mirror').value || 'aliyun';
    const switchApt = $('install-switch-apt').checked;
    let mirrors = collectMirrorList($('install-acr-mirror').value, '');
    if (mirrorSource === 'aliyun' && mirrors.length === 0) {
      mirrors = [DEFAULT_REGISTRY_MIRROR];
    }
    $('settings-backdrop').hidden = true;
    await runTaskStream(
      `安装 Docker Engine (${mirrorSource === 'aliyun' ? '阿里云源' : '官方源'})`,
      '/api/setup/docker/install/stream',
      { mirrorSource, switchApt, mirrors }
    );
  }

  async function loadSetupStatus(force = false) {
    const seq = ++state.setupSeq;
    const list = $('env-check-list');
    if (list && (!list.children.length || force)) {
      list.innerHTML = `<div class="setup-row"><span class="setup-row-detail">正在检测 WSL 2 与 Docker 运行环境...</span></div>`;
    }
    try {
      const st = await api(`/api/setup/status${force ? '?force=1' : ''}`);
      if (seq !== state.setupSeq) return;
      const mirrors = st.registryMirrors || [];
      const aliyunMirror = mirrors.find((m) => m.includes('.mirror.aliyuncs.com')) || '';
      const otherMirrors = mirrors.filter((m) => m !== aliyunMirror);
      const activeEl = document.activeElement;
      if (force || (activeEl !== $('mirror-aliyun-input') && activeEl !== $('mirror-custom-textarea'))) {
        $('mirror-aliyun-input').value = aliyunMirror;
        if (mirrors.length === 0 && !state.mirrorsClearedByUser) {
          $('mirror-custom-textarea').value = DEFAULT_REGISTRY_MIRROR;
        } else {
          $('mirror-custom-textarea').value = otherMirrors.join('\n');
        }
      }
      if (aliyunMirror && !$('install-acr-mirror').value.trim()) {
        $('install-acr-mirror').value = aliyunMirror;
      }
      $('mirror-status-hint').textContent = mirrors.length
        ? `已启用 ${mirrors.length} 个加速源`
        : (state.mirrorsClearedByUser ? '未配置加速源' : '未配置加速源（已预填默认 DaoCloud，点击保存生效）');
      $('btn-install-docker').textContent = st.dockerInstalled ? '重装 / 修复 Docker' : '安装 Docker';

      const onlineDL = $('online-distros-datalist');
      if (onlineDL && Array.isArray(st.onlineDistros)) {
        onlineDL.innerHTML = '';
        for (const d of st.onlineDistros) {
          const opt = document.createElement('option');
          opt.value = d.name;
          opt.textContent = d.friendlyName ? `${d.name} — ${d.friendlyName}` : d.name;
          onlineDL.appendChild(opt);
        }
      }

      if (list) {
        list.innerHTML = '';
        for (const c of st.checks || []) {
          const row = document.createElement('div');
          row.className = 'setup-row';
          const info = document.createElement('div');
          info.className = 'setup-row-info';
          const dot = document.createElement('span');
          dot.className = `status-dot ${c.status === 'ok' ? 'ok' : (c.status === 'warn' ? 'warn' : '')}`;
          const lbl = document.createElement('span');
          lbl.className = 'setup-row-label';
          lbl.textContent = c.label;
          const det = document.createElement('span');
          det.className = 'setup-row-detail';
          det.textContent = c.detail;
          info.append(dot, lbl, det);
          row.appendChild(info);

          if (c.action) {
            const labelMap = {
              install_wsl: '立即安装',
              upgrade_wsl2: '升级 WSL 2',
              enable_systemd: '开启 systemd',
              install_docker: '一键安装',
              fix_docker_perm: '修复权限',
              start_docker: '启动 Docker',
            };
            const actBtn = mkBtn(labelMap[c.action] || '修复', 'btn btn-secondary btn-xs', () => {
              runSetupAction(c.action, actBtn, true).catch((e) => toast(e.message, 'err'));
            });
            row.appendChild(actBtn);
          }
          list.appendChild(row);
        }
      }
    } catch (err) {
      if (seq !== state.setupSeq) return;
      if (list) {
        list.innerHTML = '';
        const row = document.createElement('div');
        row.className = 'setup-row';
        row.textContent = `环境检测失败: ${err.message}`;
        list.appendChild(row);
      }
    }
  }

  function populateImageDatalist() {
    const dl = $('local-images-datalist');
    if (!dl) return;
    dl.innerHTML = '';
    for (const im of state.images || []) {
      if (im.repository === '<none>' || im.tag === '<none>') continue;
      const opt = document.createElement('option');
      opt.value = `${im.repository}:${im.tag}`;
      dl.appendChild(opt);
    }
  }

  async function openRunContainerModal(presetImage = '') {
    if (!state.images.length && state.overview?.dockerRunning) {
      api('/api/images').then((imgs) => {
        renderImages(imgs);
        populateImageDatalist();
      }).catch(() => {});
    }
    populateImageDatalist();
    $('run-image').value = presetImage || '';
    $('run-name').value = '';
    $('run-ports').value = '';
    $('run-volumes').value = '';
    $('run-env').value = '';
    $('run-restart').value = 'unless-stopped';
    $('run-gpus-wrap').hidden = !state.overview?.gpu;
    $('run-gpus').checked = false;
    $('run-container-backdrop').hidden = false;
    if (presetImage) {
      $('run-name').focus();
    } else {
      $('run-image').focus();
    }
  }

  function closeTopOverlay() {
    if (!$('confirm-backdrop').hidden) { $('confirm-backdrop').hidden = true; return true; }
    if (!$('restore-vol-backdrop').hidden) { $('restore-vol-backdrop').hidden = true; return true; }
    if (!$('pull-backdrop').hidden) { $('pull-backdrop').hidden = true; return true; }
    if (!$('run-container-backdrop').hidden) { $('run-container-backdrop').hidden = true; return true; }
    if (!$('export-backdrop').hidden) { $('export-backdrop').hidden = true; return true; }
    if (!$('new-compose-backdrop').hidden) { $('new-compose-backdrop').hidden = true; return true; }
    if (!$('editor-backdrop').hidden) { $('editor-backdrop').hidden = true; return true; }
    if (!$('settings-backdrop').hidden) { $('settings-backdrop').hidden = true; return true; }
    if (!$('logs-backdrop').hidden) { closeLogsDrawer(); return true; }
    if (state.popoverOpen) { closeAllPopovers(); return true; }
    return false;
  }

  async function refreshAll(force = false) {
    if (state.shuttingDown) return;
    const seq = ++state.refreshSeq;
    state.refreshInFlight = true;
    try {
      const clearStoppedResources = () => {
        renderContainers([]);
        renderCompose([]);
        renderImages([]);
        renderVolumes([]);
        state.composeLoadedOnce = false;
      };

      const launchViewTasks = () => {
        const tasks = [];
        if (state.view === 'containers' || state.view === 'compose' || force) {
          tasks.push(api('/api/containers').then((list) => {
            if (seq === state.refreshSeq) renderContainers(list);
          }).catch(() => {}));
        }
        if (state.view === 'compose' || !state.composeLoadedOnce || force) {
          tasks.push(api('/api/compose').then((list) => {
            if (seq !== state.refreshSeq) return;
            state.composeLoadedOnce = true;
            renderCompose(list);
          }).catch(() => {}));
        }
        if (state.view === 'images' || force) {
          tasks.push(api('/api/images').then((imgs) => {
            if (seq === state.refreshSeq) renderImages(imgs);
          }).catch(() => {}));
        }
        if (state.view === 'volumes' || force) {
          tasks.push(api('/api/volumes').then((vols) => {
            if (seq === state.refreshSeq) renderVolumes(vols);
          }).catch(() => {}));
        }
        if (state.view === 'backups' || ((state.view === 'images' || state.view === 'volumes') && !state.backups) || force) {
          tasks.push(api('/api/backups').then((b) => {
            if (seq === state.refreshSeq) renderBackups(b);
          }).catch(() => {}));
        }
        return tasks;
      };

      if (state.overview?.dockerRunning && !force) {
        const ovP = api('/api/overview').then((ov) => {
          if (seq !== state.refreshSeq) return ov;
          renderOverview(ov);
          if (!ov.dockerRunning) {
            clearStoppedResources();
          }
          return ov;
        });
        await Promise.all([ovP, ...launchViewTasks()]);
        return;
      }

      const ov = await api(`/api/overview${force ? '?force=1' : ''}`);
      if (seq !== state.refreshSeq) return;
      renderOverview(ov);
      if (ov.dockerRunning) {
        await Promise.all(launchViewTasks());
      } else {
        clearStoppedResources();
        if (state.view === 'backups') {
          await api('/api/backups').then((b) => {
            if (seq === state.refreshSeq) renderBackups(b);
          }).catch(() => {});
        }
      }
    } catch {} finally {
      if (seq === state.refreshSeq) {
        state.refreshInFlight = false;
      }
    }
  }

  function bindEvents() {
    document.querySelectorAll('.tab-btn').forEach((b) => {
      b.addEventListener('click', () => switchView(b.dataset.view));
    });

    $('distro-select').addEventListener('change', async (e) => {
      const val = e.target.value;
      if (!val) return;
      try {
        await api('/api/distro/select', { method: 'POST', body: JSON.stringify({ distro: val }) });
        state.statsWarmupDone = false;
        if (!$('logs-backdrop').hidden) closeLogsDrawer();
        toast(`已切换至 ${val}`);
        refreshAll(true);
      } catch (err) { toast(err.message, 'err'); }
    });

    document.addEventListener('click', () => closeAllPopovers());

    let tipWarmIn = 0;
    let tipWarmOut = 0;
    document.addEventListener('mouseover', (e) => {
      const target = e.target.closest?.('[data-tip]');
      if (!target) return;
      clearTimeout(tipWarmOut);
      if (document.body.dataset.tipWarm !== '1' && !tipWarmIn) {
        tipWarmIn = setTimeout(() => {
          tipWarmIn = 0;
          document.body.dataset.tipWarm = '1';
        }, 200);
      }
    });
    document.addEventListener('mouseout', (e) => {
      const target = e.target.closest?.('[data-tip]');
      if (!target) return;
      clearTimeout(tipWarmIn);
      tipWarmIn = 0;
      clearTimeout(tipWarmOut);
      tipWarmOut = setTimeout(() => {
        delete document.body.dataset.tipWarm;
      }, 320);
    });
    $('toaster').addEventListener('mouseenter', () => { state.toastHovered = true; });
    $('toaster').addEventListener('mouseleave', () => { state.toastHovered = false; });

    document.addEventListener('keydown', (e) => {
      const activeTag = document.activeElement?.tagName;
      const inEditable = ['INPUT', 'TEXTAREA', 'SELECT'].includes(activeTag) || document.activeElement?.isContentEditable;
      if (e.key === 'Escape') {
        if ((document.activeElement === $('container-search') || document.activeElement === $('image-search') || document.activeElement === $('volume-search')) && document.activeElement.value) {
          document.activeElement.value = '';
          if (document.activeElement === $('container-search')) {
            state.containerSearch = '';
            renderContainers(state.containers);
          } else if (document.activeElement === $('image-search')) {
            state.imageSearch = '';
            renderImages(state.images);
          } else {
            state.volumeSearch = '';
            renderVolumes(state.volumes);
          }
          document.activeElement.blur();
          return;
        }
        closeTopOverlay();
      } else if (e.key === '/' && !inEditable && !e.ctrlKey && !e.metaKey && !e.altKey) {
        if (state.view === 'containers') {
          e.preventDefault();
          $('container-search').focus();
        } else if (state.view === 'images') {
          e.preventDefault();
          $('image-search').focus();
        } else if (state.view === 'volumes') {
          e.preventDefault();
          $('volume-search').focus();
        }
      } else if (!inEditable && !e.ctrlKey && !e.metaKey && !e.altKey && $('auth-backdrop').hidden) {
        const anyOpen = !['logs-backdrop', 'editor-backdrop', 'settings-backdrop', 'pull-backdrop', 'run-container-backdrop', 'export-backdrop', 'new-compose-backdrop', 'restore-vol-backdrop', 'confirm-backdrop'].every((id) => $(id).hidden);
        if (anyOpen) return;
        const tabMap = { '1': 'containers', '2': 'compose', '3': 'images', '4': 'volumes', '5': 'backups' };
        if (tabMap[e.key]) {
          e.preventDefault();
          switchView(tabMap[e.key]);
        } else if (e.key === 'r' || e.key === 'R') {
          e.preventDefault();
          $('btn-refresh-now').click();
        }
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's' && !$('editor-backdrop').hidden && !state.editorReadOnly) {
        e.preventDefault();
        saveEditorYAML(false, false);
      }
    });

    [
      ['logs-backdrop', closeLogsDrawer],
      ['editor-backdrop', () => { $('editor-backdrop').hidden = true; }],
      ['settings-backdrop', () => { $('settings-backdrop').hidden = true; }],
      ['pull-backdrop', () => { $('pull-backdrop').hidden = true; }],
      ['run-container-backdrop', () => { $('run-container-backdrop').hidden = true; }],
      ['export-backdrop', () => { $('export-backdrop').hidden = true; }],
      ['new-compose-backdrop', () => { $('new-compose-backdrop').hidden = true; }],
      ['restore-vol-backdrop', () => { $('restore-vol-backdrop').hidden = true; }],
      ['confirm-backdrop', () => { $('confirm-backdrop').hidden = true; }],
    ].forEach(([id, closeFn]) => {
      $(id).addEventListener('click', (e) => {
        if (e.target === $(id)) closeFn();
      });
    });

    $('btn-wsl-power').addEventListener('click', async () => {
      const running = state.overview && state.overview.wslState === 'Running';
      const distro = state.overview?.selectedDistro || 'WSL';
      if (running) {
        confirmDo(`休眠 ${distro}`, '将优雅停止运行中容器并关闭 WSL 释放内存，确认执行？', async () => {
          await withBtnBusy($('btn-wsl-power'), async () => {
            const res = await api('/api/wsl/stop', { method: 'POST' });
            state.statsWarmupDone = false;
            toast(res.output || '已休眠');
            refreshAll(true);
          });
        });
      } else {
        await withBtnBusy($('btn-wsl-power'), async () => {
          const res = await api('/api/wsl/start', { method: 'POST' });
          state.statsWarmupDone = false;
          toast(res.output || '已启动');
          refreshAll(true);
        });
      }
    });

    $('btn-open-term').addEventListener('click', () => api('/api/wsl/terminal', { method: 'POST' }).catch((e) => toast(e.message, 'err')));
    $('btn-refresh-now').addEventListener('click', () => withBtnBusy($('btn-refresh-now'), async () => {
      await refreshAll(true);
      toast('状态已刷新');
    }));
    $('btn-open-compose-dir').addEventListener('click', () => api('/api/wsl/explorer?target=docker', { method: 'POST' }).catch((e) => toast(e.message, 'err')));
    $('btn-open-backup-dir').addEventListener('click', () => api('/api/wsl/explorer?target=backup', { method: 'POST' }).catch((e) => toast(e.message, 'err')));

    $('btn-sys-menu').addEventListener('click', (e) => {
      e.stopPropagation();
      const willOpen = $('sys-popover').hidden;
      closeAllPopovers();
      $('sys-popover').hidden = !willOpen;
      $('sys-menu-anchor')?.classList.toggle('open', willOpen);
      state.popoverOpen = willOpen;
    });

    $('sys-popover').addEventListener('click', async (e) => {
      const item = e.target.closest('.pop-item');
      if (!item) return;
      e.stopPropagation();
      closeAllPopovers();
      const act = item.dataset.sys;
      try {
        if (act === 'open-docker') {
          await api('/api/wsl/explorer?target=docker', { method: 'POST' });
        } else if (act === 'open-backup') {
          await api('/api/wsl/explorer?target=backup', { method: 'POST' });
        } else if (act === 'restart-docker') {
          await api('/api/wsl/restart-docker', { method: 'POST' });
          state.statsWarmupDone = false;
          toast('Docker 服务已重启');
          refreshAll(true);
        } else if (act === 'drop-cache') {
          await api('/api/wsl/drop-cache', { method: 'POST' });
          toast('已释放 Linux 页缓存');
          refreshAll();
        } else if (act === 'shutdown-mgr') {
          confirmDo(
            '退出管理器',
            '仅关闭本地管理页面服务，WSL 与后台容器会继续运行。确认退出？',
            async () => {
              await api('/api/manager/shutdown', { method: 'POST' }).catch(() => {});
              enterShutdownState();
            }
          );
        }
      } catch (err) { toast(err.message, 'err'); }
    });

    [
      ['chip-state', 'setup'],
      ['chip-mem', 'wsl'],
      ['chip-disk', 'paths'],
    ].forEach(([id, tab]) => {
      const el = $(id);
      if (!el) return;
      el.addEventListener('click', () => openSettingsDrawer(tab));
      el.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          openSettingsDrawer(tab);
        }
      });
    });

    $('settings-tabs').addEventListener('click', (e) => {
      const btn = e.target.closest('.seg');
      if (!btn) return;
      switchSettingsTab(btn.dataset.stab);
    });

    $('btn-open-settings').addEventListener('click', () => {
      const hasWarn = $('env-warn-dot') && !$('env-warn-dot').hidden;
      openSettingsDrawer(hasWarn ? 'setup' : (state.settingsVisited ? state.settingsTab : 'setup'));
    });
    $('btn-open-mirrors').addEventListener('click', () => openSettingsDrawer('mirrors'));
    $('btn-close-settings').addEventListener('click', () => { $('settings-backdrop').hidden = true; });
    $('btn-recheck-env').addEventListener('click', () => withBtnBusy($('btn-recheck-env'), () => loadSetupStatus(true)));

    $('mirrors-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const mirrors = collectMirrorList($('mirror-aliyun-input').value, $('mirror-custom-textarea').value);
      await withBtnBusy($('btn-save-mirrors'), async () => {
        try {
          const res = await api('/api/setup/mirrors', {
            method: 'PUT',
            body: JSON.stringify({ mirrors }),
          });
          toast(res.message || '镜像加速源已保存');
          state.mirrorsClearedByUser = false;
          await refreshAll(true);
          loadSetupStatus();
        } catch (e) { toast(e.message, 'err'); }
      });
    });

    $('btn-switch-apt-aliyun').addEventListener('click', () => {
      $('settings-backdrop').hidden = true;
      runTaskStream('切换 WSL APT 为阿里云源', '/api/setup/apt-mirror/stream', {});
    });

    $('btn-install-docker').addEventListener('click', () => {
      triggerInstallDocker().catch((e) => toast(e.message, 'err'));
    });

    $('btn-install-wsl').addEventListener('click', () => {
      const distro = $('install-wsl-distro').value.trim() || 'Ubuntu-24.04';
      const location = $('install-wsl-location').value.trim();
      $('settings-backdrop').hidden = true;
      runTaskStream(`安装 WSL 2 (${distro})`, '/api/setup/wsl/install/stream', { distro, location });
    });

    $('btn-fill-wsl-loc').addEventListener('click', () => {
      const distro = $('install-wsl-distro').value.trim() || 'Ubuntu-24.04';
      $('install-wsl-location').value = recommendedWSLLocation(distro);
      state.autoWslLoc = true;
    });
    const syncWslLocPlaceholder = () => {
      const distro = $('install-wsl-distro').value.trim() || 'Ubuntu-24.04';
      const rec = recommendedWSLLocation(distro);
      $('install-wsl-location').placeholder = `例如 ${rec}`;
      if (state.autoWslLoc) {
        $('install-wsl-location').value = rec;
      }
    };
    $('install-wsl-distro').addEventListener('input', syncWslLocPlaceholder);
    $('install-wsl-distro').addEventListener('change', syncWslLocPlaceholder);
    $('install-wsl-location').addEventListener('input', () => { state.autoWslLoc = false; });

    document.querySelectorAll('[data-mirror-add]').forEach((chip) => {
      chip.addEventListener('click', () => {
        const url = chip.dataset.mirrorAdd;
        const ta = $('mirror-custom-textarea');
        const lines = ta.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
        if (!lines.includes(url)) {
          lines.push(url);
          ta.value = lines.join('\n');
        }
        ta.focus();
      });
    });
    $('btn-clear-mirrors').addEventListener('click', () => {
      state.mirrorsClearedByUser = true;
      $('mirror-aliyun-input').value = '';
      $('mirror-custom-textarea').value = '';
      $('mirror-aliyun-input').focus();
    });

    $('paths-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const roots = $('cfg-compose-roots').value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      try {
        const res = await api('/api/settings', {
          method: 'PUT',
          body: JSON.stringify({
            backupDir: $('cfg-backup-dir').value.trim(),
            composeRoots: roots,
            autoExitMinutes: Number($('cfg-auto-exit')?.value || 0),
            autoSleepMinutes: Number($('cfg-auto-sleep')?.value || 0),
          }),
        });
        toast(res.message || '路径设置已保存');
        $('settings-backdrop').hidden = true;
        refreshAll();
      } catch (e) { toast(e.message, 'err'); }
    });

    $('wslconfig-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('/api/settings', {
          method: 'PUT',
          body: JSON.stringify({
            wslConfig: {
              memoryGb: Number($('cfg-memory').value),
              processors: Number($('cfg-processors').value),
              swapGb: Number($('cfg-swap').value),
              autoMemoryReclaim: $('cfg-reclaim').value,
              localhostForwarding: $('cfg-localhost').checked,
              autoProxy: $('cfg-autoproxy').checked,
            },
          }),
        });
        toast(res.message || '已保存 .wslconfig（休眠重启后生效）');
        $('settings-backdrop').hidden = true;
      } catch (e) { toast(e.message, 'err'); }
    });

    $('container-search').addEventListener('input', (e) => {
      state.containerSearch = e.target.value;
      renderContainers(state.containers);
    });
    $('image-search').addEventListener('input', (e) => {
      state.imageSearch = e.target.value;
      renderImages(state.images);
    });
    $('image-filter').addEventListener('click', (e) => {
      const btn = e.target.closest('.seg');
      if (!btn) return;
      state.imageFilter = btn.dataset.ifilter;
      document.querySelectorAll('#image-filter .seg').forEach((b) => b.classList.toggle('active', b === btn));
      renderImages(state.images);
    });
    $('volume-search').addEventListener('input', (e) => {
      state.volumeSearch = e.target.value;
      renderVolumes(state.volumes);
    });
    $('volume-filter').addEventListener('click', (e) => {
      const btn = e.target.closest('.seg');
      if (!btn) return;
      state.volumeFilter = btn.dataset.vfilter;
      document.querySelectorAll('#volume-filter .seg').forEach((b) => b.classList.toggle('active', b === btn));
      renderVolumes(state.volumes);
    });
    $('backup-filter').addEventListener('click', (e) => {
      const btn = e.target.closest('.seg');
      if (!btn) return;
      state.backupKind = btn.dataset.bkind;
      document.querySelectorAll('#backup-filter .seg').forEach((b) => b.classList.toggle('active', b === btn));
      if (state.backups) renderBackups(state.backups);
    });
    $('container-filter').addEventListener('click', (e) => {
      const btn = e.target.closest('.seg');
      if (!btn) return;
      state.containerFilter = btn.dataset.filter;
      document.querySelectorAll('#container-filter .seg').forEach((b) => b.classList.toggle('active', b === btn));
      renderContainers(state.containers);
    });

    $('run-presets').addEventListener('click', (e) => {
      const chip = e.target.closest('[data-run-preset]');
      if (!chip) return;
      const preset = RUN_PRESETS[chip.dataset.runPreset];
      if (!preset) return;
      $('run-image').value = preset.image;
      $('run-name').value = preset.name;
      $('run-ports').value = preset.ports;
      $('run-volumes').value = preset.volumes;
      $('run-env').value = preset.env;
      if (preset.image) {
        $('run-name').focus();
      } else {
        $('run-image').focus();
      }
    });

    const closeRun = () => { $('run-container-backdrop').hidden = true; };
    $('btn-open-run').addEventListener('click', () => openRunContainerModal(''));
    $('btn-close-run').addEventListener('click', closeRun);
    $('btn-cancel-run').addEventListener('click', closeRun);
    $('run-container-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const splitLines = (v) => String(v || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      const image = $('run-image').value.trim();
      if (!image) return;
      const payload = {
        image,
        name: $('run-name').value.trim(),
        restart: $('run-restart').value || 'unless-stopped',
        ports: splitLines($('run-ports').value),
        volumes: splitLines($('run-volumes').value),
        env: splitLines($('run-env').value),
        gpusAll: !$('run-gpus-wrap').hidden && $('run-gpus').checked,
      };
      closeRun();
      if (state.view !== 'containers') switchView('containers');
      runTaskStream(`运行容器: ${image}`, '/api/containers/run/stream', payload);
    });

    const closePull = () => { $('pull-backdrop').hidden = true; };
    $('btn-open-pull').addEventListener('click', () => {
      $('pull-ref').value = '';
      $('pull-backdrop').hidden = false;
      $('pull-ref').focus();
    });
    $('btn-close-pull').addEventListener('click', closePull);
    $('btn-cancel-pull').addEventListener('click', closePull);
    $('pull-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const ref = $('pull-ref').value.trim();
      if (!ref) return;
      closePull();
      runTaskStream(`拉取镜像: ${ref}`, '/api/images/pull/stream', { ref });
    });

    $('btn-prune-safe').addEventListener('click', () => confirmDo(
      '清理悬空缓存',
      '将清理悬空镜像 (<none>) 与构建缓存（不会删除已使用镜像或命名数据卷）。继续？',
      async () => {
        const res = await api('/api/docker/prune', {
          method: 'POST',
          body: JSON.stringify({ danglingImages: true, buildCache: true }),
        });
        $('task-console').hidden = false;
        $('task-spinner').hidden = true;
        $('task-console-title').textContent = '清理结果';
        $('task-console-body').textContent = res.output || '完成';
        toast('缓存已清理');
        refreshAll();
      }
    ));

    const closeExport = () => { $('export-backdrop').hidden = true; };
    $('btn-open-export').addEventListener('click', () => openExportModal());
    $('btn-open-export-vol').addEventListener('click', () => openExportModal('volume'));
    $('btn-close-export').addEventListener('click', closeExport);
    $('btn-cancel-export').addEventListener('click', closeExport);
    $('export-type-switch').addEventListener('click', (e) => {
      const btn = e.target.closest('.seg');
      if (!btn) return;
      setExportKind(btn.dataset.kind);
    });
    $('btn-do-export').addEventListener('click', () => {
      closeExport();
      if (state.exportKind === 'image') {
        const ref = $('export-image-select').value;
        if (ref) startExportImage(ref);
      } else {
        const name = $('export-volume-select').value;
        if (name) startExportVolume(name);
      }
    });

    const closeRestoreVol = () => { $('restore-vol-backdrop').hidden = true; };
    $('btn-close-restore-vol').addEventListener('click', closeRestoreVol);
    $('btn-cancel-restore-vol').addEventListener('click', closeRestoreVol);
    $('restore-vol-target').addEventListener('input', updateRestoreVolumeWarn);
    $('restore-vol-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const target = $('restore-vol-target').value.trim();
      const file = state.restoreVolumeFile;
      if (!target || !file) return;
      closeRestoreVol();
      runTaskStream(`恢复数据卷: ${target}`, '/api/backups/restore-volume/stream', { file, target });
    });

    $('btn-close-logs').addEventListener('click', closeLogsDrawer);
    $('logs-filter').addEventListener('input', () => {
      state.logNeedsFullSync = true;
      renderFilteredLogs(false);
    });
    $('logs-tail').addEventListener('change', loadLogs);
    $('logs-follow').addEventListener('change', loadLogs);
    $('btn-copy-logs').addEventListener('click', () => {
      navigator.clipboard?.writeText($('logs-pre').textContent);
      toast('已复制日志');
    });
    $('btn-download-logs').addEventListener('click', () => {
      const text = $('logs-pre').textContent || '';
      const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${(state.currentLogId || 'container').replace(/[^a-zA-Z0-9._-]/g, '_')}.log`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });

    $('btn-close-editor').addEventListener('click', () => { $('editor-backdrop').hidden = true; });
    $('btn-validate-yaml').addEventListener('click', () => saveEditorYAML(true));
    $('btn-save-yaml').addEventListener('click', () => saveEditorYAML(false, false));
    $('btn-save-up-yaml').addEventListener('click', () => saveEditorYAML(false, true));

    ['yaml-textarea', 'new-compose-yaml'].forEach((id) => {
      $(id).addEventListener('keydown', (e) => {
        if (e.key === 'Tab') {
          e.preventDefault();
          const el = e.target;
          const s = el.selectionStart;
          const end = el.selectionEnd;
          el.value = el.value.slice(0, s) + '  ' + el.value.slice(end);
          el.selectionStart = el.selectionEnd = s + 2;
        }
      });
    });

    $('btn-new-compose').addEventListener('click', () => {
      $('new-compose-name').value = '';
      $('new-compose-template').value = 'blank';
      $('new-compose-yaml').value = TEMPLATES.blank;
      const roots = (state.overview?.appConfig?.composeRoots) || ['~/docker'];
      const rootSel = $('new-compose-root');
      rootSel.innerHTML = '';
      roots.forEach((r, idx) => {
        const opt = document.createElement('option');
        opt.value = String(idx);
        opt.textContent = r;
        rootSel.appendChild(opt);
      });
      $('new-compose-root-field').hidden = roots.length <= 1;
      $('new-compose-backdrop').hidden = false;
      $('new-compose-name').focus();
    });
    $('new-compose-template').addEventListener('change', (e) => {
      $('new-compose-yaml').value = TEMPLATES[e.target.value] || TEMPLATES.blank;
    });
    const closeNew = () => { $('new-compose-backdrop').hidden = true; };
    $('btn-close-new-compose').addEventListener('click', closeNew);
    $('btn-cancel-new-compose').addEventListener('click', closeNew);
    $('btn-create-compose').addEventListener('click', async () => {
      try {
        await api('/api/compose', {
          method: 'POST',
          body: JSON.stringify({
            rootIndex: Number($('new-compose-root').value || 0),
            name: $('new-compose-name').value.trim(),
            content: $('new-compose-yaml').value,
          }),
        });
        toast('项目已创建');
        closeNew();
        refreshAll();
      } catch (e) { toast(e.message, 'err'); }
    });

    $('btn-cancel-task').addEventListener('click', () => confirmDo(
      '中止当前任务',
      '强行中止正在进行的导入/导出或操作可能导致数据不完整，确认中止？',
      () => {
        if (state.taskAbort) {
          state.taskAbort.abort();
          toast('已中止任务', 'err');
        }
      }
    ));
    $('btn-clear-console').addEventListener('click', () => {
      state.taskLines = [];
      $('task-console-body').textContent = '';
    });
    $('btn-close-console').addEventListener('click', () => {
      $('task-console').hidden = true;
      syncTaskPill();
    });
    $('btn-task-pill').addEventListener('click', () => {
      $('task-console').hidden = false;
      syncTaskPill();
    });
    $('btn-confirm-cancel').addEventListener('click', () => { $('confirm-backdrop').hidden = true; });
    $('btn-confirm-ok').addEventListener('click', async () => {
      $('confirm-backdrop').hidden = true;
      if (state.confirmAction) {
        try { await state.confirmAction(); } catch (e) { toast(e.message, 'err'); }
        state.confirmAction = null;
      }
    });

    $('auth-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const tok = $('auth-token-input').value.trim();
      if (!tok) return;
      try {
        await api('/api/auth/session', { method: 'POST', body: JSON.stringify({ token: tok }) });
        state.authToken = tok;
        $('auth-token-input').value = '';
        $('auth-backdrop').hidden = true;
        toast('会话令牌验证成功');
        refreshAll(true);
      } catch (err) {
        toast(err.message, 'err');
      }
    });

    if ($('btn-close-tab')) {
      $('btn-close-tab').addEventListener('click', attemptCloseWindow);
    }

    const sendHeartbeat = () => {
      if (state.shuttingDown || document.hidden || !$('auth-backdrop').hidden) return;
      api('/api/heartbeat', { method: 'POST', body: '{}' }).catch(() => {});
    };
    document.addEventListener('visibilitychange', () => {
      if (!state.shuttingDown && !document.hidden) sendHeartbeat();
    });
    state.heartbeatTimerId = setInterval(sendHeartbeat, 30000);

    state.refreshTimerId = setInterval(() => {
      if (state.shuttingDown || document.hidden || !$('auth-backdrop').hidden || state.refreshInFlight || state.popoverOpen || state.busyActions > 0 || !$('editor-backdrop').hidden || !$('new-compose-backdrop').hidden || !$('settings-backdrop').hidden || !$('pull-backdrop').hidden || !$('run-container-backdrop').hidden || !$('export-backdrop').hidden || !$('restore-vol-backdrop').hidden) {
        return;
      }
      refreshAll();
    }, 5000);
  }

  async function bootstrapApp() {
    initTheme();
    bindEvents();
    if (location.hash.startsWith('#token=')) {
      const tok = decodeURIComponent(location.hash.slice('#token='.length));
      history.replaceState(null, '', location.pathname + location.search);
      if (tok) {
        state.authToken = tok;
        try {
          await api('/api/auth/session', { method: 'POST', body: JSON.stringify({ token: tok }) });
        } catch {}
      }
    }
    refreshAll();
  }

  bootstrapApp();
})();
