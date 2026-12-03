(() => {
  "use strict";

  const XHR_HEADER = "light-docker-manager";
  const TAB_META = {
    overview: ["环境概览", "macOS 原生 Docker 引擎与容器状态"],
    containers: ["容器管理", "启停容器、直达端口与交互终端"],
    compose: ["Compose 编排", "多服务项目扫描、YAML 编辑与启停"],
    images: ["本地镜像", "拉取、启动、导出与清理镜像"],
    volumes: ["数据卷", "持久化存储导出与生命周期管理"],
    backups: ["备份恢复", "镜像与数据卷安全归档恢复"]
  };

  const COMPOSE_TEMPLATES = {
    nginx: `services:\n  web:\n    image: nginx:alpine\n    ports:\n      - "8080:80"\n    restart: unless-stopped\n`,
    redis: `services:\n  redis:\n    image: redis:7-alpine\n    ports:\n      - "6379:6379"\n    restart: unless-stopped\n`,
    postgres: `services:\n  db:\n    image: postgres:16-alpine\n    environment:\n      POSTGRES_PASSWORD: change_me_local\n    ports:\n      - "5432:5432"\n    volumes:\n      - pgdata:/var/lib/postgresql/data\n    restart: unless-stopped\n\nvolumes:\n  pgdata:\n`,
    blank: `services:\n  app:\n    image: alpine:latest\n    command: ["sleep", "infinity"]\n`
  };

  let authToken = "";
  let currentTab = "overview";
  let lastOverview = null;
  let lastConfig = null;
  let lastSetupStatus = null;
  let mirrorPresets = [];
  let cachedContainers = [];
  let currentEditingComposePath = "";
  let currentRestoreArchive = "";
  let activeEventSource = null;
  let activeStreamAbort = null;
  let refreshSeq = 0;
  let shuttingDown = false;
  let heartbeatTimerId = 0;

  function $(id) {
    return document.getElementById(id);
  }

  function attemptCloseWindow() {
    try { window.open("", "_self"); } catch (_) {}
    try { window.close(); } catch (_) {}
  }

  function enterShutdownState() {
    shuttingDown = true;
    if (heartbeatTimerId) {
      window.clearInterval(heartbeatTimerId);
      heartbeatTimerId = 0;
    }
    closeStreamModal();
    for (const modal of document.querySelectorAll(".modal:not(.is-hidden)")) {
      modal.classList.add("is-hidden");
    }
    if ($("appShell")) $("appShell").classList.add("is-hidden");
    if ($("shutdownOverlay")) $("shutdownOverlay").classList.remove("is-hidden");
    document.title = "已退出 · Light Docker Manager";
    attemptCloseWindow();
    window.setTimeout(attemptCloseWindow, 120);
  }

  function bootstrapToken() {
    const hash = window.location.hash || "";
    const match = hash.match(/token=([A-Za-z0-9_-]+)/);
    if (match) {
      authToken = match[1];
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }
  }

  function showToast(msg, isError = false) {
    const el = $("toastBanner");
    el.textContent = msg;
    el.classList.remove("is-hidden", "is-error");
    if (isError) {
      el.classList.add("is-error");
    }
    window.clearTimeout(showToast._timer);
    showToast._timer = window.setTimeout(() => el.classList.add("is-hidden"), 3500);
  }

  async function apiFetch(url, options = {}) {
    const headers = Object.assign({}, options.headers || {}, {
      "X-Requested-With": XHR_HEADER
    });
    if (authToken) {
      headers["Authorization"] = "Bearer " + authToken;
    }
    if (options.body && typeof options.body === "string") {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(url, Object.assign({}, options, { headers }));
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || data.ok === false) {
      throw new Error(data.error || ("请求失败 (" + resp.status + ")"));
    }
    return data;
  }

  function openModal(id) {
    $(id).classList.remove("is-hidden");
  }

  function closeModal(id) {
    $(id).classList.add("is-hidden");
  }

  function closeStreamModal() {
    if (activeEventSource) {
      activeEventSource.close();
      activeEventSource = null;
    }
    if (activeStreamAbort) {
      activeStreamAbort.abort();
      activeStreamAbort = null;
    }
    closeModal("streamModal");
  }

  async function streamPostSSE(url, payload, title) {
    closeStreamModal();
    $("streamModalTitle").textContent = title;
    const outEl = $("streamLogOutput");
    outEl.textContent = "正在连接任务流…\n";
    openModal("streamModal");

    activeStreamAbort = new AbortController();
    const headers = {
      "Content-Type": "application/json",
      "X-Requested-With": XHR_HEADER
    };
    if (authToken) {
      headers["Authorization"] = "Bearer " + authToken;
    }

    try {
      const resp = await fetch(url, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
        signal: activeStreamAbort.signal
      });
      if (!resp.ok || !resp.body) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData.error || ("任务启动失败 (" + resp.status + ")"));
      }
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      let currentEvent = "log";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const lines = buf.split("\n");
        buf = lines.pop() || "";
        for (const rawLine of lines) {
          const line = rawLine.replace(/\r$/, "");
          if (line === "") {
            currentEvent = "log";
            continue;
          }
          if (line.startsWith("event:")) {
            currentEvent = line.slice(6).trim();
          } else if (line.startsWith("data:")) {
            const text = line.slice(5).trimStart();
            if (currentEvent === "error") {
              outEl.textContent += "[错误] " + text + "\n";
              showToast(text, true);
            } else if (currentEvent === "done") {
              outEl.textContent += "\n[完成] " + text + "\n";
              showToast("操作完成");
              refreshActiveTab();
            } else {
              outEl.textContent += text + "\n";
            }
            outEl.scrollTop = outEl.scrollHeight;
          }
        }
      }
    } catch (err) {
      if (err.name !== "AbortError") {
        outEl.textContent += "\n[中断] " + err.message + "\n";
        showToast(err.message, true);
      }
    } finally {
      activeStreamAbort = null;
    }
  }

  function openContainerLogStream(containerId) {
    closeStreamModal();
    $("streamModalTitle").textContent = "实时日志 · " + containerId;
    const outEl = $("streamLogOutput");
    outEl.textContent = "正在读取日志…\n";
    openModal("streamModal");

    const es = new EventSource("/api/containers/logs/stream?id=" + encodeURIComponent(containerId) + "&tail=200");
    activeEventSource = es;
    es.addEventListener("log", (ev) => {
      outEl.textContent += ev.data + "\n";
      outEl.scrollTop = outEl.scrollHeight;
    });
    es.addEventListener("error", (ev) => {
      if (ev.data) {
        outEl.textContent += "[提示] " + ev.data + "\n";
      }
    });
    es.addEventListener("done", () => {
      outEl.textContent += "\n[日志流已结束]\n";
      es.close();
      activeEventSource = null;
    });
  }

  function renderOverview(data) {
    const ov = data.overview;
    lastOverview = ov;
    lastConfig = data.config;

    const ctxSel = $("ctxSelect");
    ctxSel.textContent = "";
    const contexts = ov.contexts || [];
    for (const c of contexts) {
      const opt = document.createElement("option");
      opt.value = c.name;
      opt.textContent = c.name + (c.current ? " (当前)" : "");
      if (c.name === ov.selectedContext) opt.selected = true;
      ctxSel.appendChild(opt);
    }

    $("orbstackBanner").classList.toggle("is-hidden", Boolean(ov.dockerInstalled));
    $("installOrbstackBtn").classList.toggle("is-hidden", !ov.brewInstalled);

    const canStart = !ov.dockerRunning && Boolean(ov.dockerInstalled || ov.backendInstalled);
    $("startDockerBtn").classList.toggle("is-hidden", !canStart);

    $("kpiEngineValue").textContent = ov.dockerRunning ? (ov.backendName || "Docker") : (ov.dockerInstalled ? "未运行" : "未安装");
    $("kpiEngineSub").textContent = ov.dockerRunning
      ? ("v" + (ov.dockerVersion || "-") + (ov.dockerArch ? " · " + ov.dockerArch : ""))
      : ((ov.dockerInstalled || ov.backendInstalled) ? "点击右上角「启动 Docker」" : "推荐安装轻量级 OrbStack");

    $("kpiContainersValue").textContent = ov.runningCount + " / " + ov.containerCount;
    $("kpiContainersSub").textContent = ov.composeVersion ? ("Compose v" + ov.composeVersion) : "Compose 插件待探测";

    $("kpiStorageValue").textContent = ov.imageCount + " 镜像 · " + ov.volumeCount + " 卷";
    $("kpiStorageSub").textContent = "当前上下文：" + (ov.selectedContext || "default");

    const memAlloc = ov.dockerMemTotalGb ? ov.dockerMemTotalGb.toFixed(1) + " GiB" : "-";
    const diskText = ov.diskTotalGb ? (ov.diskFreeGb.toFixed(1) + " / " + ov.diskTotalGb.toFixed(0) + " GiB 可用") : "磁盘统计仅 macOS 可用";
    $("kpiMemoryValue").textContent = memAlloc;
    $("kpiMemorySub").textContent = "宿主 " + (ov.hostRamGb || "-") + " GiB · " + diskText;

    const pct = (ov.hostRamGb > 0 && ov.dockerMemTotalGb > 0)
      ? Math.min(100, Math.round((ov.dockerMemTotalGb / ov.hostRamGb) * 100))
      : 0;
    $("kpiMemProgress").value = pct;

    $("overviewTimestamp").textContent = "更新于 " + (ov.timestamp || "-");

    const diagList = $("diagList");
    diagList.textContent = "";
    for (const d of (ov.diagnostics || [])) {
      const card = document.createElement("div");
      card.className = "diag-item is-" + (d.level || "ok");
      const title = document.createElement("strong");
      title.textContent = d.title;
      const detail = document.createElement("span");
      detail.className = "muted";
      detail.textContent = d.detail + (d.hint ? (" · " + d.hint) : "");
      card.append(title, detail);
      diagList.appendChild(card);
    }
  }

  function makeBtn(label, cls, onClick, title) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "btn btn-sm " + cls;
    b.textContent = label;
    if (title) b.title = title;
    b.addEventListener("click", onClick);
    return b;
  }

  function buildPortNode(p, label) {
    const safeHttp = Boolean(p.isHttp && p.url && (p.url.startsWith("http://") || p.url.startsWith("https://")));
    if (safeHttp) {
      const a = document.createElement("a");
      a.className = "port-link";
      a.href = p.url;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.title = "在浏览器打开 " + p.url;
      a.textContent = "↗ " + label;
      return a;
    }
    const copyVal = p.copyVal || ((p.hostIp || "127.0.0.1") + ":" + p.hostPort);
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "port-link port-copy";
    btn.title = "点击复制 " + copyVal;
    btn.textContent = label;
    btn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(copyVal);
        showToast("已复制: " + copyVal);
      } catch (_) {
        showToast("地址: " + copyVal);
      }
    });
    return btn;
  }

  function renderContainers(list) {
    cachedContainers = list || [];
    const q = ($("containerFilter").value || "").trim().toLowerCase();
    const tbody = $("containersTbody");
    tbody.textContent = "";

    const filtered = cachedContainers.filter((c) => {
      if (!q) return true;
      return c.name.toLowerCase().includes(q) || c.image.toLowerCase().includes(q) || (c.project || "").toLowerCase().includes(q);
    });

    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "muted";
      td.textContent = "暂无匹配容器";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const c of filtered) {
      const tr = document.createElement("tr");

      const tdName = document.createElement("td");
      const strong = document.createElement("strong");
      strong.textContent = c.name;
      const sub = document.createElement("div");
      sub.className = "muted";
      sub.textContent = c.id + (c.project ? (" · " + c.project) : "");
      tdName.append(strong, sub);

      const tdImg = document.createElement("td");
      tdImg.textContent = c.image;

      const tdState = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = "badge " + (c.state === "running" ? "badge-running" : "badge-stopped");
      badge.textContent = c.state;
      tdState.appendChild(badge);

      const tdPorts = document.createElement("td");
      if (c.bindings && c.bindings.length > 0) {
        for (const p of c.bindings) {
          const firstPort = String(p.hostPort || "").split("-")[0];
          const label = p.hostPort + "→" + p.containerPort;
          if (/^\d{1,5}$/.test(firstPort)) {
            tdPorts.appendChild(buildPortNode(p, label));
          } else {
            const span = document.createElement("span");
            span.className = "muted";
            span.textContent = label + " ";
            tdPorts.appendChild(span);
          }
        }
      } else {
        tdPorts.textContent = "-";
      }

      const tdAct = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "row-actions";
      if (c.state === "running") {
        wrap.appendChild(makeBtn("停止", "btn-secondary", () => doContainerAction(c.id, "stop")));
        wrap.appendChild(makeBtn("重启", "btn-secondary", () => doContainerAction(c.id, "restart")));
        wrap.appendChild(makeBtn("终端", "btn-secondary", () => openContainerTerm(c.id), "在 macOS Terminal 中进入容器 Shell"));
      } else {
        wrap.appendChild(makeBtn("启动", "btn-primary", () => doContainerAction(c.id, "start")));
      }
      wrap.appendChild(makeBtn("日志", "btn-secondary", () => openContainerLogStream(c.id)));
      wrap.appendChild(makeBtn("删除", "btn-danger", () => doContainerAction(c.id, "rm")));
      tdAct.appendChild(wrap);

      tr.append(tdName, tdImg, tdState, tdPorts, tdAct);
      tbody.appendChild(tr);
    }
  }

  async function doContainerAction(id, action) {
    if (action === "rm" && !window.confirm("确认强制删除容器 " + id + "？")) return;
    try {
      await apiFetch("/api/containers/action", {
        method: "POST",
        body: JSON.stringify({ id, action })
      });
      showToast("操作已执行");
      refreshActiveTab();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function openContainerTerm(id) {
    try {
      await apiFetch("/api/containers/terminal", {
        method: "POST",
        body: JSON.stringify({ id })
      });
      showToast("已打开 Terminal.app");
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderCompose(projects) {
    const tbody = $("composeTbody");
    tbody.textContent = "";
    if (!projects || projects.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "muted";
      td.textContent = "未发现 Compose 项目，可在「设置 → 路径」中添加扫描目录";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const p of projects) {
      const tr = document.createElement("tr");
      const tdName = document.createElement("td");
      const st = document.createElement("strong");
      st.textContent = p.name;
      tdName.appendChild(st);

      const tdDir = document.createElement("td");
      tdDir.textContent = p.workDir || "-";

      const tdStatus = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = "badge " + (p.running > 0 ? "badge-running" : "badge-stopped");
      badge.textContent = p.running + "/" + p.total + (p.status ? (" · " + p.status) : "");
      tdStatus.appendChild(badge);

      const tdSvc = document.createElement("td");
      const svcText = document.createElement("div");
      svcText.textContent = (p.services && p.services.length > 0) ? p.services.join(", ") : "-";
      tdSvc.appendChild(svcText);

      const seenPorts = new Set();
      const projPorts = [];
      for (const c of cachedContainers) {
        if (c.state !== "running" || !c.project || c.project.toLowerCase() !== p.name.toLowerCase()) continue;
        for (const bp of c.bindings || []) {
          const k = (bp.isHttp && bp.url) ? bp.url : (bp.copyVal || (bp.hostPort + "->" + bp.containerPort));
          if (!k || seenPorts.has(k)) continue;
          seenPorts.add(k);
          projPorts.push(bp);
        }
      }
      if (projPorts.length > 0) {
        const epWrap = document.createElement("div");
        epWrap.className = "compose-ports";
        for (const bp of projPorts.slice(0, 6)) {
          epWrap.appendChild(buildPortNode(bp, bp.hostPort + "→" + bp.containerPort));
        }
        tdSvc.appendChild(epWrap);
      }

      const tdAct = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "row-actions";
      wrap.appendChild(makeBtn("Up", "btn-primary", () => streamPostSSE("/api/compose/action/stream", { workDir: p.workDir, project: p.name, action: "up" }, "Compose Up · " + p.name)));
      wrap.appendChild(makeBtn("Down", "btn-secondary", () => streamPostSSE("/api/compose/action/stream", { workDir: p.workDir, project: p.name, action: "down" }, "Compose Down · " + p.name)));
      wrap.appendChild(makeBtn("Pull", "btn-secondary", () => streamPostSSE("/api/compose/action/stream", { workDir: p.workDir, project: p.name, action: "pull" }, "Compose Pull · " + p.name)));
      if (p.total > 0) {
        wrap.appendChild(makeBtn("查看容器", "btn-secondary", () => {
          $("containerFilter").value = p.name;
          switchTab("containers");
        }));
      }
      if (p.configFile) {
        wrap.appendChild(makeBtn("编辑 YAML", "btn-secondary", () => openComposeEditor(p.configFile)));
      }
      tdAct.appendChild(wrap);
      tr.append(tdName, tdDir, tdStatus, tdSvc, tdAct);
      tbody.appendChild(tr);
    }
  }

  async function openComposeEditor(filePath) {
    try {
      const res = await apiFetch("/api/compose/file?path=" + encodeURIComponent(filePath));
      currentEditingComposePath = filePath;
      $("editComposePath").textContent = filePath;
      $("editComposeContent").value = res.content || "";
      openModal("composeEditorModal");
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderImages(images) {
    const tbody = $("imagesTbody");
    tbody.textContent = "";
    if (!images || images.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "muted";
      td.textContent = "暂无本地镜像";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const img of images) {
      const fullRef = (img.repository && img.repository !== "<none>")
        ? (img.repository + ":" + (img.tag || "latest"))
        : img.id;
      const tr = document.createElement("tr");

      const tdRepo = document.createElement("td");
      tdRepo.textContent = fullRef;

      const tdID = document.createElement("td");
      const code = document.createElement("code");
      code.textContent = img.id;
      tdID.appendChild(code);

      const tdSize = document.createElement("td");
      tdSize.textContent = img.size;

      const tdCreated = document.createElement("td");
      tdCreated.textContent = img.created;

      const tdAct = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "row-actions";
      wrap.appendChild(makeBtn("运行", "btn-primary", () => {
        $("runImage").value = fullRef;
        openModal("runModal");
      }));
      wrap.appendChild(makeBtn("导出", "btn-secondary", () => {
        streamPostSSE("/api/backups/export/image/stream", { image: fullRef }, "导出镜像 · " + fullRef);
      }));
      wrap.appendChild(makeBtn("删除", "btn-danger", async () => {
        if (!window.confirm("确认删除镜像 " + fullRef + "？")) return;
        try {
          await apiFetch("/api/images/remove", { method: "POST", body: JSON.stringify({ id: fullRef, force: false }) });
          showToast("镜像已删除");
          refreshActiveTab();
        } catch (err) {
          showToast(err.message, true);
        }
      }));
      tdAct.appendChild(wrap);
      tr.append(tdRepo, tdID, tdSize, tdCreated, tdAct);
      tbody.appendChild(tr);
    }
  }

  function renderVolumes(volumes) {
    const tbody = $("volumesTbody");
    tbody.textContent = "";
    if (!volumes || volumes.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "muted";
      td.textContent = "暂无数据卷";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const v of volumes) {
      const tr = document.createElement("tr");
      const tdName = document.createElement("td");
      tdName.textContent = v.name;
      const tdDriver = document.createElement("td");
      tdDriver.textContent = v.driver;
      const tdSize = document.createElement("td");
      tdSize.textContent = v.size || "-";
      const tdLinks = document.createElement("td");
      tdLinks.textContent = String(v.links || 0);

      const tdAct = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "row-actions";
      wrap.appendChild(makeBtn("导出", "btn-secondary", () => {
        streamPostSSE("/api/backups/export/volume/stream", { volume: v.name }, "导出数据卷 · " + v.name);
      }));
      wrap.appendChild(makeBtn("删除", "btn-danger", async () => {
        if (!window.confirm("确认永久删除数据卷 " + v.name + "？")) return;
        try {
          await apiFetch("/api/volumes/remove", { method: "POST", body: JSON.stringify({ name: v.name }) });
          showToast("数据卷已删除");
          refreshActiveTab();
        } catch (err) {
          showToast(err.message, true);
        }
      }));
      tdAct.appendChild(wrap);
      tr.append(tdName, tdDriver, tdSize, tdLinks, tdAct);
      tbody.appendChild(tr);
    }
  }

  function renderBackups(summary) {
    $("backupDirLabel").textContent = summary.dir || "-";
    $("backupTotalLabel").textContent = summary.totalSize || "0 B";

    const tbody = $("backupsTbody");
    tbody.textContent = "";
    const entries = summary.entries || [];
    if (entries.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "muted";
      td.textContent = "暂无备份归档文件";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const e of entries) {
      const tr = document.createElement("tr");
      const tdName = document.createElement("td");
      tdName.textContent = e.name;
      const tdKind = document.createElement("td");
      tdKind.textContent = e.kind === "image" ? "镜像" : (e.kind === "volume" ? "数据卷" : "归档");
      const tdSize = document.createElement("td");
      tdSize.textContent = e.sizeHuman;
      const tdTime = document.createElement("td");
      tdTime.textContent = e.modTime;

      const tdAct = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "row-actions";
      if (e.kind === "image") {
        wrap.appendChild(makeBtn("恢复镜像", "btn-primary", () => {
          streamPostSSE("/api/backups/restore/image/stream", { archive: e.name }, "导入镜像 · " + e.name);
        }));
      } else {
        wrap.appendChild(makeBtn("恢复到卷", "btn-primary", () => {
          currentRestoreArchive = e.name;
          $("restoreArchiveName").textContent = e.name;
          $("restoreTargetVolume").value = "";
          openModal("restoreVolumeModal");
        }));
      }
      wrap.appendChild(makeBtn("删除", "btn-danger", async () => {
        if (!window.confirm("确认删除归档文件 " + e.name + "？")) return;
        try {
          await apiFetch("/api/backups/delete", { method: "POST", body: JSON.stringify({ name: e.name }) });
          showToast("归档已删除");
          refreshActiveTab();
        } catch (err) {
          showToast(err.message, true);
        }
      }));
      tdAct.appendChild(wrap);
      tr.append(tdName, tdKind, tdSize, tdTime, tdAct);
      tbody.appendChild(tr);
    }
  }

  async function refreshActiveTab(force = false) {
    if (shuttingDown) return;
    const seq = ++refreshSeq;
    const ovReq = apiFetch("/api/overview" + (force ? "?refresh=1" : ""));
    let tabReq = null;
    let applyTab = null;

    switch (currentTab) {
      case "containers":
        tabReq = apiFetch("/api/containers");
        applyTab = (res) => renderContainers(res.containers);
        break;
      case "compose":
        tabReq = Promise.all([apiFetch("/api/compose"), apiFetch("/api/containers")]);
        applyTab = ([compRes, contRes]) => {
          cachedContainers = (contRes && contRes.containers) || cachedContainers;
          renderCompose(compRes.projects);
        };
        break;
      case "images":
        tabReq = apiFetch("/api/images");
        applyTab = (res) => renderImages(res.images);
        break;
      case "volumes":
        tabReq = apiFetch("/api/volumes");
        applyTab = (res) => renderVolumes(res.volumes);
        break;
      case "backups":
        tabReq = apiFetch("/api/backups");
        applyTab = (res) => renderBackups(res.summary);
        break;
    }

    try {
      if (tabReq) {
        const [ovData, tabData] = await Promise.all([ovReq, tabReq]);
        if (seq !== refreshSeq) return;
        renderOverview(ovData);
        applyTab(tabData);
      } else {
        const ovData = await ovReq;
        if (seq !== refreshSeq) return;
        renderOverview(ovData);
      }
    } catch (err) {
      if (seq === refreshSeq) {
        showToast(err.message, true);
      }
    }
  }

  function switchTab(tab) {
    currentTab = tab;
    for (const btn of document.querySelectorAll(".nav-item")) {
      btn.classList.toggle("is-active", btn.dataset.tab === tab);
    }
    for (const panel of document.querySelectorAll(".tab-panel")) {
      panel.classList.toggle("is-hidden", panel.id !== "tab-" + tab);
    }
    const meta = TAB_META[tab] || ["Light Docker Manager", ""];
    $("pageTitle").textContent = meta[0];
    $("pageSubtitle").textContent = meta[1];
    refreshActiveTab();
  }

  async function openSettings() {
    try {
      const [sRes, setupRes] = await Promise.all([
        apiFetch("/api/settings"),
        apiFetch("/api/setup/status")
      ]);
      lastConfig = sRes.config;
      lastSetupStatus = setupRes.status;
      mirrorPresets = setupRes.presets || [];

      const hw = sRes.hardware || {};
      $("hwInfoLabel").textContent = (hw.chip || "Apple Silicon") + " · " + (hw.cpuCores || "-") + " 核心 · " + (hw.totalRamGb || "-") + " GiB";
      $("backendInfoLabel").textContent = (lastSetupStatus.backendName || "Docker CLI") + (lastSetupStatus.dockerRunning ? "（运行中）" : "（未运行）");
      $("daemonPathLabel").textContent = lastSetupStatus.daemonConfigPath || "~/.docker/daemon.json";

      if (lastSetupStatus.orbStackInstalled) {
        $("settingsOrbstackTip").textContent = "已安装 OrbStack（Apple Silicon 轻量原生后端），无需笨重的 Docker Desktop。";
      } else if (lastSetupStatus.dockerDesktopInstalled) {
        $("settingsOrbstackTip").textContent = "当前已安装 Docker Desktop；如需更低内存占用与秒级启动，可切换至轻量级 OrbStack (orbstack.dev)。";
      } else {
        $("settingsOrbstackTip").textContent = "未检测到容器后端；推荐安装轻量级 OrbStack（brew install --cask orbstack 或访问 orbstack.dev）替代笨重的 Docker Desktop。";
      }

      const activeMirrors = lastSetupStatus.mirrors || [];
      $("mirrorsInput").value = activeMirrors.length > 0
        ? activeMirrors.join("\n")
        : (mirrorPresets.join("\n") || "https://docker.m.daocloud.io");
      $("composeRootsInput").value = (lastConfig.composeRoots || []).join("\n");
      $("backupDirInput").value = lastConfig.backupDir || "";
      $("listenAddrInput").value = lastConfig.listenAddr || "127.0.0.1:19876";
      $("autoExitSelect").value = String(lastConfig.autoExitMinutes || 0);

      openModal("settingsModal");
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function bindEvents() {
    for (const btn of document.querySelectorAll(".nav-item")) {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    }

    for (const btn of document.querySelectorAll("[data-close]")) {
      btn.addEventListener("click", () => closeModal(btn.dataset.close));
    }

    for (const tabBtn of document.querySelectorAll(".modal-tab")) {
      tabBtn.addEventListener("click", () => {
        for (const b of document.querySelectorAll(".modal-tab")) {
          b.classList.toggle("is-active", b === tabBtn);
        }
        for (const p of document.querySelectorAll(".stab-panel")) {
          p.classList.toggle("is-hidden", p.id !== "stab-" + tabBtn.dataset.stab);
        }
      });
    }

    $("ctxSelect").addEventListener("change", async (e) => {
      try {
        await apiFetch("/api/context/select", {
          method: "POST",
          body: JSON.stringify({ context: e.target.value })
        });
        showToast("已切换上下文: " + e.target.value);
        refreshActiveTab(true);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $("refreshAllBtn").addEventListener("click", () => refreshActiveTab(true));

    $("installOrbstackBtn").addEventListener("click", () => {
      streamPostSSE("/api/setup/install-orbstack/stream", {}, "安装 OrbStack (Homebrew)");
    });

    $("copyOrbstackCmdBtn").addEventListener("click", async () => {
      const cmd = "brew install --cask orbstack";
      try {
        await navigator.clipboard.writeText(cmd);
        showToast("已复制: " + cmd);
      } catch (_) {
        showToast("请手动执行: " + cmd);
      }
    });

    $("startDockerBtn").addEventListener("click", async () => {
      try {
        showToast("正在拉起本机 Docker 引擎…");
        const res = await apiFetch("/api/docker/start", { method: "POST" });
        showToast(res.message || "已启动");
        refreshActiveTab(true);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $("openTerminalBtn").addEventListener("click", async () => {
      try {
        await apiFetch("/api/host/open-terminal", { method: "POST" });
      } catch (err) {
        showToast(err.message, true);
      }
    });

    const openFinder = async () => {
      try {
        await apiFetch("/api/host/open-finder", { method: "POST" });
      } catch (err) {
        showToast(err.message, true);
      }
    };
    $("openFinderBtn").addEventListener("click", openFinder);
    $("openFinderBtn2").addEventListener("click", openFinder);

    $("pruneSafeBtn").addEventListener("click", async () => {
      if (!window.confirm("将清理悬空镜像与构建缓存（保留数据卷与正在使用的镜像），确认继续？")) return;
      try {
        const res = await apiFetch("/api/docker/prune", { method: "POST" });
        showToast("安全清理完成");
        if (res.output) {
          $("streamModalTitle").textContent = "安全清理结果";
          $("streamLogOutput").textContent = res.output;
          openModal("streamModal");
        }
        refreshActiveTab(true);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $("shutdownBtn").addEventListener("click", async () => {
      if (!window.confirm("确认退出本地 Light Docker Manager 服务？")) return;
      await apiFetch("/api/manager/shutdown", { method: "POST" }).catch(() => {});
      enterShutdownState();
    });

    $("closeTabBtn").addEventListener("click", attemptCloseWindow);

    $("containerFilter").addEventListener("input", () => renderContainers(cachedContainers));

    $("openRunModalBtn").addEventListener("click", () => openModal("runModal"));
    $("openRunModalBtn2").addEventListener("click", () => openModal("runModal"));

    $("submitRunBtn").addEventListener("click", () => {
      const image = $("runImage").value.trim();
      if (!image) {
        showToast("请输入镜像名称", true);
        return;
      }
      const ports = $("runPorts").value.split("\n").map((s) => s.trim()).filter(Boolean);
      const volumes = $("runVolumes").value.split("\n").map((s) => s.trim()).filter(Boolean);
      const env = {};
      for (const line of $("runEnv").value.split("\n")) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        const eq = trimmed.indexOf("=");
        if (eq > 0) {
          env[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1);
        }
      }
      closeModal("runModal");
      streamPostSSE("/api/containers/run/stream", {
        image,
        name: $("runName").value.trim(),
        ports,
        volumes,
        env,
        restart: $("runRestart").value,
        detach: true
      }, "启动容器 · " + image);
    });

    $("openSettingsBtn").addEventListener("click", openSettings);

    $("fillMirrorPresetsBtn").addEventListener("click", () => {
      $("mirrorsInput").value = mirrorPresets.join("\n");
    });

    $("saveMirrorsBtn").addEventListener("click", async () => {
      const mirrors = $("mirrorsInput").value.split("\n").map((s) => s.trim()).filter(Boolean);
      try {
        const res = await apiFetch("/api/setup/mirrors", {
          method: "POST",
          body: JSON.stringify({ mirrors })
        });
        showToast(res.message || "镜像源已保存");
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $("saveSettingsBtn").addEventListener("click", async () => {
      const composeRoots = $("composeRootsInput").value.split("\n").map((s) => s.trim()).filter(Boolean);
      const next = {
        dockerContext: lastConfig ? lastConfig.dockerContext : "",
        composeRoots,
        backupDir: $("backupDirInput").value.trim(),
        listenAddr: $("listenAddrInput").value.trim(),
        autoExitMinutes: Number($("autoExitSelect").value || 0)
      };
      try {
        const res = await apiFetch("/api/settings", {
          method: "POST",
          body: JSON.stringify(next)
        });
        lastConfig = res.config;
        showToast("路径配置已保存");
        closeModal("settingsModal");
        refreshActiveTab(true);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $("pullImageBtn").addEventListener("click", () => {
      const image = $("pullImageInput").value.trim();
      if (!image) {
        showToast("请输入要拉取的镜像名称", true);
        return;
      }
      streamPostSSE("/api/images/pull/stream", { image }, "拉取镜像 · " + image);
    });

    $("openCreateComposeBtn").addEventListener("click", () => {
      const sel = $("composeRootSelect");
      sel.textContent = "";
      const roots = (lastConfig && lastConfig.composeRoots) || [];
      for (const r of roots) {
        const opt = document.createElement("option");
        opt.value = r;
        opt.textContent = r;
        sel.appendChild(opt);
      }
      if (roots.length === 0) {
        showToast("请先在「设置 → 路径」添加 Compose 扫描目录", true);
        return;
      }
      $("composeTemplateSelect").value = "nginx";
      $("newComposeContent").value = COMPOSE_TEMPLATES.nginx;
      openModal("createComposeModal");
    });

    $("composeTemplateSelect").addEventListener("change", (e) => {
      $("newComposeContent").value = COMPOSE_TEMPLATES[e.target.value] || "";
    });

    $("submitCreateComposeBtn").addEventListener("click", async () => {
      try {
        await apiFetch("/api/compose/create", {
          method: "POST",
          body: JSON.stringify({
            rootDir: $("composeRootSelect").value,
            name: $("newComposeName").value.trim(),
            content: $("newComposeContent").value
          })
        });
        showToast("Compose 项目已创建");
        closeModal("createComposeModal");
        refreshActiveTab();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $("saveComposeFileBtn").addEventListener("click", async () => {
      try {
        await apiFetch("/api/compose/file", {
          method: "POST",
          body: JSON.stringify({
            path: currentEditingComposePath,
            content: $("editComposeContent").value
          })
        });
        showToast("Compose YAML 已保存");
        closeModal("composeEditorModal");
        refreshActiveTab();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $("confirmRestoreVolumeBtn").addEventListener("click", () => {
      const vol = $("restoreTargetVolume").value.trim();
      if (!vol) {
        showToast("请输入目标数据卷名称", true);
        return;
      }
      closeModal("restoreVolumeModal");
      streamPostSSE("/api/backups/restore/volume/stream", {
        archive: currentRestoreArchive,
        volume: vol
      }, "恢复数据卷 · " + vol);
    });

    $("closeStreamModalBtn").addEventListener("click", closeStreamModal);
    $("closeStreamModalBtn2").addEventListener("click", closeStreamModal);

    document.addEventListener("keydown", (e) => {
      if (e.key !== "Escape") return;
      if (!$("streamModal").classList.contains("is-hidden")) {
        closeStreamModal();
        return;
      }
      for (const modal of document.querySelectorAll(".modal:not(.is-hidden)")) {
        modal.classList.add("is-hidden");
      }
    });

    const sendHeartbeat = () => {
      if (shuttingDown || document.hidden) return;
      apiFetch("/api/heartbeat", { method: "POST", body: "{}" }).catch(() => {});
    };
    document.addEventListener("visibilitychange", () => {
      if (!shuttingDown && !document.hidden) sendHeartbeat();
    });
    heartbeatTimerId = window.setInterval(sendHeartbeat, 30000);
  }

  async function init() {
    bootstrapToken();
    bindEvents();
    try {
      await apiFetch("/api/auth/session", { method: "POST" });
    } catch (_) {
      // Initial cookie hydration best-effort; bearer header remains active.
    }
    refreshActiveTab(true);
  }

  document.addEventListener("DOMContentLoaded", init);
})();
