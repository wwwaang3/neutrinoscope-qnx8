(function () {
  const THREAD_COLORS = [
    "#38bdf8",
    "#10b981",
    "#a78bfa",
    "#f59e0b",
    "#fb7185",
    "#2dd4bf",
  ];

  const CODELAB_STEPS = [
    {
      id: "step1",
      title: "1. Migrate .build from QNX 7.x to 8.0",
      duration: "5 min",
      goal: "Catch removed io-pkt/npm-* stacks, 0777 permissions, and missing secpol before calling mkifs.",
      explanation:
        "QNX Neutrino 8.0 removes the legacy io-pkt networking subsystem in favor of modular io-sock and tightens default root capability boundaries via secpol. Running `neutrinoscope ifs-lint` on your host validates buildfiles in milliseconds and emits SARIF 2.1.0 for GitHub Code Scanning.",
      cmd: "go run ./cmd/neutrinoscope ifs-lint --format table testdata/qnx7_legacy_broken.build\ngo run ./cmd/neutrinoscope ifs-lint --format sarif --strict testdata/qnx8_healthy.build > qnx8.sarif",
      actionLabel: "Load Broken QNX 7->8 Build in Linter",
      onAction: () => {
        switchTab("ifs");
        loadBuildPreset("broken_qnx7");
      },
    },
    {
      id: "step2",
      title: "2. Validate QNX SDP 8.0 CMake Toolchains",
      duration: "4 min",
      goal: "Verify qcc/q++ compilers and 64-bit target tuples (gcc_ntoaarch64le / gcc_ntox86_64).",
      explanation:
        "QNX SDP 8.0 deprecates `-lang-c++` on `qcc` (requiring `q++`) and focuses on 64-bit targets (`aarch64le` and `x86_64`). `neutrinoscope cmake-check` validates both CMake toolchain files and `CMakePresets.json` before invoking `cmake`.",
      cmd: "go run ./cmd/neutrinoscope cmake-check templates/qnx8-aarch64le.toolchain.cmake\ngo run ./cmd/neutrinoscope cmake-check testdata/legacy_qnx7.toolchain.cmake",
      actionLabel: "Inspect qnx8-app.build in Linter",
      onAction: () => {
        switchTab("ifs");
        loadBuildPreset("rt_demo_qnx8");
      },
    },
    {
      id: "step3",
      title: "3. Capture & Diagnose Priority Inversion",
      duration: "8 min",
      goal: "Require procnto-smp-instr + tracelogger, then detect L/M/H mutex inversion in binary .kev logs.",
      explanation:
        "In `priority_inversion.kev`, low-priority `can_logger` (p12) acquires `sensor_bus_mtx`, high-priority `motor_ctrl` (p58) blocks at 310 us, and medium-priority `diag_compress` (p25) preempts `can_logger` until 2150 us (1840 us inversion). Enabling `PTHREAD_PRIO_INHERIT` in `examples/qnx8-rt-demo/src/main.c` eliminates unbounded preemption.",
      cmd: "go run ./cmd/neutrinoscope kev-analyze testdata/priority_inversion.kev\n# On QNX 8.0 target:\n# tracelogger -n 1 -s 3 -d /tmp/trace.kev",
      actionLabel: "Open priority_inversion.kev in Trace Analyzer",
      onAction: () => {
        switchTab("kev");
        loadKEVPreset("priority_inversion");
      },
    },
    {
      id: "step4",
      title: "4. Detect MsgSend Deadlock Cycles & ISR Spikes",
      duration: "6 min",
      goal: "Inspect synchronous IPC wait-for cycles and interrupt latency violations before deployment.",
      explanation:
        "Synchronous QNX IPC (`MsgSend` -> `MsgReceive` -> `MsgReply`) simplifies client/server design, but circular client dependencies deadlock threads indefinitely. NeutrinoScope reconstructs wait-for edges from `COMM` trace events and surfaces exact cycle paths alongside ISR duration outliers.",
      cmd: "go run ./cmd/neutrinoscope kev-analyze --isr-threshold-us 50 --strict testdata/ipc_deadlock.kev\ngo run ./cmd/neutrinoscope kev-analyze testdata/healthy_robotics.kev",
      actionLabel: "Open ipc_deadlock.kev in Trace Analyzer",
      onAction: () => {
        switchTab("kev");
        loadKEVPreset("ipc_deadlock");
      },
    },
  ];

  let activeKEVKey = "priority_inversion";
  let activeKEVBytes = null;
  let activeKEVName = "priority_inversion.kev";
  let activeBuildKey = "broken_qnx7";
  let activeBuildReport = null;
  let activeCodelabIdx = 0;

  function escapeHTML(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${tabName}`);
    });
  }

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  // --- KEV ANALYZER ---
  function initKEVPresets() {
    const container = document.getElementById("kev-preset-buttons");
    container.innerHTML = "";
    Object.entries(window.NeutrinoFixtures.kevFixtures).forEach(([key, item]) => {
      const btn = document.createElement("button");
      btn.className = "btn" + (key === activeKEVKey ? " active" : "");
      btn.textContent = item.label;
      btn.dataset.kevKey = key;
      btn.addEventListener("click", () => loadKEVPreset(key));
      container.appendChild(btn);
    });
  }

  function loadKEVPreset(key) {
    const item = window.NeutrinoFixtures.kevFixtures[key];
    if (!item) return;
    activeKEVKey = key;
    activeKEVName = item.name;
    activeKEVBytes = window.NeutrinoKEV.base64ToUint8Array(item.b64);
    document.querySelectorAll("#kev-preset-buttons .btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.kevKey === key);
    });
    document.getElementById("kev-fixture-summary").textContent = `${item.name} (${activeKEVBytes.length} bytes) — ${item.summary}`;
    renderKEVBytes(activeKEVBytes, item.name);
  }

  function renderKEVBytes(bytes, fileName) {
    try {
      const parsed = window.NeutrinoKEV.parseKEVBytes(bytes);
      const report = window.NeutrinoKEV.analyzeKEV(parsed, 50.0);
      renderKEVReport(report, fileName);
    } catch (err) {
      document.getElementById("kev-alert-area").innerHTML = `
        <div class="alert-box alert-err">
          <p class="alert-title">Binary .kev Parse Error</p>
          <p class="alert-body">${escapeHTML(err.message)}</p>
        </div>`;
    }
  }

  function renderKEVReport(rep, fileName) {
    const alertEl = document.getElementById("kev-alert-area");
    if (rep.healthy) {
      alertEl.innerHTML = `
        <div class="alert-box alert-ok">
          <p class="alert-title">HEALTHY RTOS TRACE (${escapeHTML(fileName)})</p>
          <p class="alert-body">Zero priority inversions, zero synchronous IPC deadlock cycles, and all ISRs stayed within the ${rep.isrThresholdUs.toFixed(1)} us threshold.</p>
        </div>`;
    } else {
      const issues = [];
      for (const pi of rep.priorityInversions) {
        issues.push(
          `PRIORITY INVERSION: High-prio <strong>${escapeHTML(pi.highThread)} (p${pi.highPriority})</strong> blocked on <code>${escapeHTML(pi.mutexName)}</code> held by <strong>${escapeHTML(pi.lowThread)} (p${pi.lowPriority})</strong> while <strong>${escapeHTML(pi.mediumThread)} (p${pi.mediumPriority})</strong> preempted for <strong>${pi.durationUs} us</strong> (${pi.startUs}..${pi.endUs} us). Fix: use <code>PTHREAD_PRIO_INHERIT</code>.`
        );
      }
      for (const dc of rep.deadlockCycles) {
        issues.push(`IPC DEADLOCK CYCLE: <strong>${escapeHTML(dc.detail)}</strong>. Fix: break synchronous <code>MsgSend</code> cycle with pulse or async queue.`);
      }
      for (const isr of rep.isrStats) {
        if (isr.spikes > 0) {
          issues.push(`ISR LATENCY SPIKE: <strong>IRQ ${isr.irq}</strong> peaked at <strong>${isr.maxDurationUs} us</strong> (&gt; ${rep.isrThresholdUs} us threshold). Offload deferred work to an IST thread.`);
        }
      }
      alertEl.innerHTML = `
        <div class="alert-box alert-err">
          <p class="alert-title">ANOMALIES DETECTED IN ${escapeHTML(fileName)}</p>
          ${issues.map((m) => `<p class="alert-body" style="margin-top:4px;">&bull; ${m}</p>`).join("")}
        </div>`;
    }

    document.getElementById("kev-kpis").innerHTML = [
      { label: "Target OS", value: `${rep.header.sysName || "QNX"} ${rep.header.sysRelease || "8.0"}`, sub: `${rep.header.machine || "aarch64le"} • ${rep.header.cpuNum} CPUs` },
      { label: "Trace Duration", value: `${rep.durationUs} us`, sub: `${rep.rawCount} raw -> ${rep.decodedEvents} events` },
      { label: "IPC p50 / p99", value: `${rep.ipcLatency.p50Us} / ${rep.ipcLatency.p99Us} us`, sub: `${rep.ipcLatency.completedRPCs} RPCs, ${rep.ipcLatency.pendingRPCs} pending` },
      { label: "Max ISR Latency", value: `${rep.maxISRLatencyUs} us`, sub: `Threshold: ${rep.isrThresholdUs} us` },
      { label: "Priority Inversions", value: String(rep.priorityInversions.length), sub: rep.priorityInversions.length ? "Mutex inheritance missing" : "Clean mutex handoffs" },
      { label: "Deadlock Cycles", value: String(rep.deadlockCycles.length), sub: rep.deadlockCycles.length ? "Circular MsgSend wait" : "Acyclic IPC graph" },
    ]
      .map(
        (k) => `
        <div class="kpi-card">
          <div class="kpi-label">${escapeHTML(k.label)}</div>
          <div class="kpi-value">${escapeHTML(k.value)}</div>
          <div class="kpi-sub">${escapeHTML(k.sub)}</div>
        </div>`
      )
      .join("");

    document.getElementById("kev-clock-badge").textContent = `${(rep.header.cyclesPerSec / 1e6).toFixed(1)} MHz ClockCycles`;
    document.getElementById("kev-raw-count-badge").textContent = `${rep.rawCount} × 16-byte traceevent_t`;
    document.getElementById("kev-raw-header").textContent = rep.headerText;

    renderTimelineSVG(rep);
    renderThreadsTable(rep);
    renderDeadlockAndISR(rep);
  }

  function renderTimelineSVG(rep) {
    const wrap = document.getElementById("kev-timeline-wrap");
    const cpus = Math.max(rep.header.cpuNum || 1, 1);
    const maxT = Math.max(rep.durationUs, 100);
    const width = 940;
    const leftPad = 82;
    const rightPad = 24;
    const topPad = 30;
    const rowH = 44;
    const height = topPad + cpus * rowH + 34;
    const plotW = width - leftPad - rightPad;

    const colorMap = new Map();
    let cIdx = 0;
    for (const t of rep.threads) {
      if (!colorMap.has(t.name)) {
        colorMap.set(t.name, THREAD_COLORS[cIdx % THREAD_COLORS.length]);
        cIdx++;
      }
    }

    const xOf = (us) => leftPad + (us / maxT) * plotW;

    let svg = `<svg viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Multi-core QNX RTOS Timeline">`;
    // Grid ticks
    for (let i = 0; i <= 5; i++) {
      const tVal = (maxT * i) / 5;
      const x = xOf(tVal);
      svg += `<line x1="${x}" y1="${topPad - 6}" x2="${x}" y2="${height - 22}" stroke="#1e293b" stroke-dasharray="3,3" />`;
      svg += `<text x="${x}" y="${height - 6}" fill="#94a3b8" font-size="11" font-family="monospace" text-anchor="middle">${tVal.toFixed(0)} us</text>`;
    }

    // Priority inversion highlight band
    for (const pi of rep.priorityInversions) {
      const x1 = xOf(pi.startUs);
      const w = Math.max(xOf(pi.endUs) - x1, 4);
      svg += `<rect x="${x1}" y="${topPad - 4}" width="${w}" height="${cpus * rowH}" fill="rgba(244,63,94,0.16)" stroke="#f43f5e" stroke-width="1.5" stroke-dasharray="4,2" />`;
      svg += `<text x="${x1 + w / 2}" y="18" fill="#fda4af" font-size="11" font-weight="bold" font-family="monospace" text-anchor="middle">PRIORITY INVERSION (${pi.durationUs} us)</text>`;
    }

    // CPU lanes
    for (let c = 0; c < cpus; c++) {
      const y = topPad + c * rowH;
      svg += `<rect x="${leftPad}" y="${y + 4}" width="${plotW}" height="${rowH - 10}" rx="5" fill="#0f172a" stroke="#1e293b" />`;
      svg += `<text x="12" y="${y + 25}" fill="#cbd5e1" font-size="12" font-family="monospace" font-weight="600">CPU ${c}</text>`;
    }

    // Spans
    for (const span of rep.timeline) {
      if (span.kind === "INVERSION_WINDOW") continue;
      const y = topPad + span.cpu * rowH + 6;
      const h = rowH - 14;
      const x = xOf(span.startUs);
      const w = Math.max(xOf(span.endUs) - x, 2.5);
      const fill = span.kind === "ISR" ? "#f43f5e" : colorMap.get(span.thread) || "#38bdf8";
      svg += `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="3" fill="${fill}" opacity="0.88"><title>${escapeHTML(span.thread)} (${span.startUs}..${span.endUs} us)</title></rect>`;
      if (w >= 68) {
        svg += `<text x="${x + 5}" y="${y + 19}" fill="#04111d" font-size="10.5" font-weight="700" font-family="monospace">${escapeHTML(span.thread.slice(0, Math.floor(w / 7)))}</text>`;
      }
    }

    svg += `</svg>`;
    wrap.innerHTML = svg;
  }

  function renderThreadsTable(rep) {
    const el = document.getElementById("kev-threads-table");
    const rows = rep.threads
      .map(
        (t) => `
      <tr>
        <td class="mono"><strong>${escapeHTML(t.name)}</strong></td>
        <td class="mono">${t.pid}:${t.tid}</td>
        <td class="mono">${escapeHTML(t.policy)}</td>
        <td class="mono">${t.priority}</td>
        <td class="mono">${t.cpuSharePct.toFixed(2)}%</td>
        <td class="mono">${t.runningUs.toFixed(1)} us</td>
        <td class="mono">${t.blockedUs.toFixed(1)} us</td>
      </tr>`
      )
      .join("");
    el.innerHTML = `
      <table>
        <thead>
          <tr><th>Thread</th><th>PID:TID</th><th>Policy</th><th>Prio</th><th>CPU%</th><th>Run</th><th>Blocked</th></tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>`;
  }

  function renderDeadlockAndISR(rep) {
    const svgWrap = document.getElementById("kev-deadlock-svg-wrap");
    if (rep.deadlockCycles.length > 0) {
      const nodes = rep.deadlockCycles[0].nodes.slice(0, -1);
      const w = 440;
      const h = 150;
      const cx = w / 2;
      const cy = h / 2;
      const rx = 140;
      const ry = 46;
      const pts = nodes.map((name, idx) => {
        const ang = (idx / nodes.length) * Math.PI * 2 - Math.PI / 2;
        return { name, x: cx + rx * Math.cos(ang), y: cy + ry * Math.sin(ang) };
      });
      let svg = `<div class="svg-wrap"><svg viewBox="0 0 ${w} ${h}" style="min-width:320px;" xmlns="http://www.w3.org/2000/svg">`;
      svg += `<defs><marker id="arr" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="#f43f5e"/></marker></defs>`;
      for (let i = 0; i < pts.length; i++) {
        const a = pts[i];
        const b = pts[(i + 1) % pts.length];
        const mx = (a.x + b.x) / 2;
        const my = (a.y + b.y) / 2;
        svg += `<line x1="${a.x}" y1="${a.y}" x2="${mx}" y2="${my}" stroke="#f43f5e" stroke-width="2" marker-end="url(#arr)" />`;
        svg += `<line x1="${mx}" y1="${my}" x2="${b.x}" y2="${b.y}" stroke="#f43f5e" stroke-width="2" />`;
      }
      for (const p of pts) {
        svg += `<rect x="${p.x - 58}" y="${p.y - 14}" width="116" height="28" rx="6" fill="#1e1b2e" stroke="#f43f5e" stroke-width="1.5" />`;
        svg += `<text x="${p.x}" y="${p.y + 4}" fill="#fecdd3" font-size="11" font-family="monospace" font-weight="700" text-anchor="middle">${escapeHTML(p.name)}</text>`;
      }
      svg += `</svg></div>`;
      svgWrap.innerHTML = svg;
    } else {
      svgWrap.innerHTML = `<div class="badge badge-ok" style="margin-bottom:8px;">IPC Dependency Graph: Acyclic (0 wait-for cycles)</div>`;
    }

    const isrEl = document.getElementById("kev-isr-table");
    if (rep.isrStats.length === 0) {
      isrEl.innerHTML = `<table><tbody><tr><td>No interrupt events recorded in this capture.</td></tr></tbody></table>`;
      return;
    }
    isrEl.innerHTML = `
      <table>
        <thead><tr><th>IRQ</th><th>Count</th><th>Min</th><th>Avg</th><th>Max</th><th>Spikes (&gt;${rep.isrThresholdUs}us)</th></tr></thead>
        <tbody>
          ${rep.isrStats
            .map(
              (s) => `
            <tr>
              <td class="mono">IRQ ${s.irq}</td>
              <td class="mono">${s.count}</td>
              <td class="mono">${s.minDurationUs} us</td>
              <td class="mono">${s.avgDurationUs} us</td>
              <td class="mono">${s.maxDurationUs} us</td>
              <td class="mono">${s.spikes > 0 ? `<span class="badge badge-err">${s.spikes}</span>` : `<span class="badge badge-ok">0</span>`}</td>
            </tr>`
            )
            .join("")}
        </tbody>
      </table>`;
  }

  // Drag & drop + File Upload + Download
  const fileInput = document.getElementById("kev-file-input");
  fileInput.addEventListener("change", async (e) => {
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    const buf = new Uint8Array(await f.arrayBuffer());
    activeKEVBytes = buf;
    activeKEVName = f.name;
    document.getElementById("kev-fixture-summary").textContent = `Uploaded local file: ${f.name} (${buf.length} bytes)`;
    renderKEVBytes(buf, f.name);
  });

  const dz = document.getElementById("kev-dropzone");
  dz.addEventListener("dragover", (e) => {
    e.preventDefault();
    dz.classList.add("dragover");
  });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", async (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    const f = e.dataTransfer.files && e.dataTransfer.files[0];
    if (!f) return;
    const buf = new Uint8Array(await f.arrayBuffer());
    activeKEVBytes = buf;
    activeKEVName = f.name;
    document.getElementById("kev-fixture-summary").textContent = `Dropped local file: ${f.name} (${buf.length} bytes)`;
    renderKEVBytes(buf, f.name);
  });

  document.getElementById("kev-download-btn").addEventListener("click", () => {
    if (!activeKEVBytes) return;
    const blob = new Blob([activeKEVBytes], { type: "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = activeKEVName || "trace.kev";
    a.click();
    URL.revokeObjectURL(url);
  });

  // --- IFS LINTER ---
  function initIFSPresets() {
    const container = document.getElementById("ifs-preset-buttons");
    container.innerHTML = "";
    Object.entries(window.NeutrinoFixtures.buildFixtures).forEach(([key, item]) => {
      const btn = document.createElement("button");
      btn.className = "btn" + (key === activeBuildKey ? " active" : "");
      btn.textContent = item.label;
      btn.dataset.buildKey = key;
      btn.addEventListener("click", () => loadBuildPreset(key));
      container.appendChild(btn);
    });
  }

  function loadBuildPreset(key) {
    const item = window.NeutrinoFixtures.buildFixtures[key];
    if (!item) return;
    activeBuildKey = key;
    document.querySelectorAll("#ifs-preset-buttons .btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.buildKey === key);
    });
    document.getElementById("ifs-editor").value = item.content;
    runIFSLint(item.name);
  }

  function runIFSLint(fileName) {
    const name = fileName || (window.NeutrinoFixtures.buildFixtures[activeBuildKey]?.name || "custom.build");
    const content = document.getElementById("ifs-editor").value;
    const summary = window.NeutrinoIFS.lintBuildFile(name, content);
    activeBuildReport = summary;

    const badge = document.getElementById("ifs-summary-badge");
    if (summary.errors === 0 && summary.warnings === 0) {
      badge.className = "badge badge-ok";
      badge.textContent = `PASS (${summary.arch}) • 0 issues`;
    } else {
      badge.className = summary.errors > 0 ? "badge badge-err" : "badge badge-warn";
      badge.textContent = `${summary.errors} error(s), ${summary.warnings} warning(s)`;
    }

    document.getElementById("ifs-cli-cmd").textContent =
      `go run ./cmd/neutrinoscope ifs-lint --format sarif --strict ${name} > qnx8.sarif`;

    const tbl = document.getElementById("ifs-results-table");
    if (summary.diagnostics.length === 0) {
      tbl.innerHTML = `<table><tbody><tr><td><span class="badge badge-ok">PASS</span> No QNX 8.0 image, networking, trace, or security policy issues found.</td></tr></tbody></table>`;
      return;
    }
    tbl.innerHTML = `
      <table>
        <thead><tr><th>Sev</th><th>Rule</th><th>Loc</th><th>Diagnostic &amp; Fix</th></tr></thead>
        <tbody>
          ${summary.diagnostics
            .map(
              (d) => `
            <tr>
              <td><span class="badge ${d.severity === "error" ? "badge-err" : "badge-warn"}">${escapeHTML(d.severity.toUpperCase())}</span></td>
              <td class="mono">${escapeHTML(d.ruleId)}</td>
              <td class="mono">${d.line}:${d.column}</td>
              <td>
                <div>${escapeHTML(d.message)}</div>
                <div style="color: var(--text-muted); font-size: 0.78rem; margin-top: 3px;">Fix: ${escapeHTML(d.remediation)}</div>
              </td>
            </tr>`
            )
            .join("")}
        </tbody>
      </table>`;
  }

  document.getElementById("ifs-run-btn").addEventListener("click", () => runIFSLint());
  document.getElementById("ifs-sarif-btn").addEventListener("click", () => {
    if (!activeBuildReport) runIFSLint();
    const sarif = window.NeutrinoIFS.buildSARIF(activeBuildReport);
    const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: "application/sarif+json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "neutrinoscope-ifs.sarif";
    a.click();
    URL.revokeObjectURL(url);
  });

  // --- CODELAB ---
  function renderCodelab() {
    const nav = document.getElementById("codelab-nav");
    nav.innerHTML = "";
    CODELAB_STEPS.forEach((step, idx) => {
      const btn = document.createElement("button");
      btn.className = "codelab-step-btn" + (idx === activeCodelabIdx ? " active" : "");
      btn.innerHTML = `<strong>${escapeHTML(step.title)}</strong><span>${escapeHTML(step.duration)} • ${escapeHTML(step.goal.slice(0, 56))}...</span>`;
      btn.addEventListener("click", () => {
        activeCodelabIdx = idx;
        renderCodelab();
      });
      nav.appendChild(btn);
    });

    const cur = CODELAB_STEPS[activeCodelabIdx];
    document.getElementById("codelab-progress-badge").textContent = `Step ${activeCodelabIdx + 1} / ${CODELAB_STEPS.length}`;
    const content = document.getElementById("codelab-content");
    content.innerHTML = `
      <div class="panel-header">
        <div>
          <h3 class="panel-title">${escapeHTML(cur.title)}</h3>
          <p class="panel-subtitle">${escapeHTML(cur.goal)}</p>
        </div>
        <span class="badge badge-accent">${escapeHTML(cur.duration)}</span>
      </div>
      <p style="font-size:0.92rem; line-height:1.6;">${escapeHTML(cur.explanation)}</p>
      <strong style="font-size:0.84rem; color:var(--text-muted);">Reproducible Host Commands:</strong>
      <pre class="code-block">${escapeHTML(cur.cmd)}</pre>
      <div class="controls-row" style="margin-top:16px;">
        <button class="btn btn-primary" id="codelab-try-btn">${escapeHTML(cur.actionLabel)}</button>
        ${activeCodelabIdx > 0 ? `<button class="btn" id="codelab-prev-btn">Previous</button>` : ""}
        ${activeCodelabIdx < CODELAB_STEPS.length - 1 ? `<button class="btn" id="codelab-next-btn">Next Step</button>` : ""}
      </div>`;

    document.getElementById("codelab-try-btn").addEventListener("click", cur.onAction);
    const prevBtn = document.getElementById("codelab-prev-btn");
    if (prevBtn) prevBtn.addEventListener("click", () => { activeCodelabIdx--; renderCodelab(); });
    const nextBtn = document.getElementById("codelab-next-btn");
    if (nextBtn) nextBtn.addEventListener("click", () => { activeCodelabIdx++; renderCodelab(); });
  }

  // Initialize
  initKEVPresets();
  loadKEVPreset(activeKEVKey);
  initIFSPresets();
  loadBuildPreset(activeBuildKey);
  renderCodelab();
})();
