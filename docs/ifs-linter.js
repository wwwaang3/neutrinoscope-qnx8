// NeutrinoScope client-side QNX 8.0 mkifs .build linter & SARIF 2.1.0 generator.
// Mirrors internal/ifslint rule diagnostics cleanly in the browser.

(function (global) {
  const CATALOG = [
    {
      id: "QNX8-NET-001",
      name: "LegacyQNX7Networking",
      severity: "error",
      description: "Legacy QNX 7.x io-pkt / npm-* networking components are removed in QNX 8.0; migrate to io-sock and devs-* drivers.",
    },
    {
      id: "QNX8-SEC-001",
      name: "UnsafePermissionsOrSetuid",
      severity: "error",
      description: "World-writable permissions (0777 / o+w) or unexpected setuid/setgid bits detected in boot image.",
    },
    {
      id: "QNX8-SEC-002",
      name: "MissingSecpolOrRootDrop",
      severity: "warning",
      description: "System services running without QNX 8.0 secpol policy or explicit uid/gid privilege drop.",
    },
    {
      id: "QNX8-TRACE-001",
      name: "TraceloggerWithoutInstrumentedKernel",
      severity: "error",
      description: "tracelogger or kernel trace instrumentation invoked without procnto-smp-instr / procnto-instr.",
    },
    {
      id: "QNX8-IFS-001",
      name: "DuplicateImageDestination",
      severity: "error",
      description: "Duplicate destination path defined multiple times inside mkifs image.",
    },
    {
      id: "QNX8-IFS-002",
      name: "DanglingSymlinkTarget",
      severity: "error",
      description: "Symlink defined with [type=link] points to a target not staged in the boot image.",
    },
    {
      id: "QNX8-IFS-003",
      name: "MissingSharedLibOrBootPath",
      severity: "warning",
      description: "Required C/math shared libraries (libc.so / libm.so) or PATH=/proc/boot missing for staged binaries.",
    },
  ];

  function isUnsafePerms(val) {
    const cleaned = (val || "").trim();
    if (!cleaned || cleaned === "*") return false;
    if (!/^[0-7]+$/.test(cleaned)) return cleaned.includes("777");
    const mode = parseInt(cleaned, 8);
    return (mode & 0o002) !== 0 || (mode & 0o6000) !== 0;
  }

  function detectLegacyNet(text) {
    const tokens = ["io-pkt-v6-hc", "io-pkt-v4-hc", "io-pkt-v4", "io-pkt", "npm-tcpip", "npm-qnet", "npm-", "devnp-shim"];
    return tokens.find((t) => text.includes(t)) || "";
  }

  function normalizeDest(dest) {
    const d = dest.trim();
    if (!d) return "";
    return d.startsWith("/") ? d.replace(/\/+/g, "/") : `/proc/boot/${d}`;
  }

  function baseName(p) {
    const parts = p.split("/");
    return parts[parts.length - 1] || p;
  }

  function lintBuildFile(fileName, content) {
    const lines = content.replace(/\r\n/g, "\n").split("\n");
    const diagnostics = [];

    let arch = "unspecified";
    let inBlock = "";
    let hasInstrKernel = false;
    let hasTracelogger = false;
    let traceloggerLoc = { line: 1, col: 1 };
    let hasSecpol = false;
    let hasPathProcBoot = false;
    let hasLibc = false;
    let hasLibm = false;
    let hasAutoso = false;
    let hasUserBinary = false;
    let hasMathConsumer = false;
    let firstBinLoc = { line: 1, col: 1 };
    let activeUID = "";

    const stagedDests = new Map();
    const stagedBase = new Set();
    const links = [];
    const privSvcs = [];

    function add(ruleId, severity, message, remediation, line, col = 1) {
      diagnostics.push({ ruleId, severity, message, remediation, file: fileName, line, column: col });
    }

    for (let idx = 0; idx < lines.length; idx++) {
      const lineNo = idx + 1;
      const raw = lines[idx];
      const noComment = raw.replace(/#.*$/, "");
      const trimmed = noComment.trim();
      if (!trimmed) continue;

      if (trimmed.includes("autoso")) hasAutoso = true;
      const virtMatch = trimmed.match(/\[virtual=([^,\]]+)/);
      if (virtMatch) arch = virtMatch[1];

      if (trimmed.includes(".bootstrap") && trimmed.includes("{")) {
        inBlock = ".bootstrap";
        continue;
      }
      if (trimmed.includes("[+script]") && trimmed.includes("{")) {
        inBlock = "+script";
        continue;
      }
      if (inBlock && trimmed === "}") {
        inBlock = "";
        continue;
      }

      const lower = trimmed.toLowerCase();
      if (lower.includes("secpol")) hasSecpol = true;
      if (lower.includes("procnto-smp-instr") || lower.includes("procnto-instr")) hasInstrKernel = true;

      const netTok = detectLegacyNet(lower);
      if (netTok) {
        add(
          "QNX8-NET-001",
          "error",
          `legacy QNX 7.x networking component "${netTok}" is unsupported on QNX 8.0`,
          "Replace io-pkt* and npm-*.so with QNX 8.0 modular io-sock and devs-*.so drivers.",
          lineNo,
          raw.indexOf(trimmed) + 1
        );
      }

      // Parse inline or persistent `[...]` attributes
      const attrRegex = /\[([^\]]+)\]/g;
      let m;
      let lineUID = activeUID;
      let isLink = false;
      const strippedLine = trimmed.replace(attrRegex, (_, inner) => {
        for (const part of inner.split(/[\s,]+/)) {
          const [k, v] = part.split("=");
          if (k === "perms" && isUnsafePerms(v)) {
            add(
              "QNX8-SEC-001",
              "error",
              `unsafe file permissions [perms=${v}] in buildfile`,
              "Restrict permissions to 0755 for executables or 0644/0440 for configs; avoid 0777 or setuid bits.",
              lineNo,
              1
            );
          }
          if (k === "uid" && v !== undefined) lineUID = v;
          if (k === "type" && v === "link") isLink = true;
        }
        return "";
      }).trim();

      if (!strippedLine) {
        // persistent attr line
        const uidOnly = trimmed.match(/uid=(\d+)/);
        if (uidOnly) activeUID = uidOnly[1];
        continue;
      }

      if (inBlock === ".bootstrap" || inBlock === "+script") {
        if (strippedLine.startsWith("PATH=") && strippedLine.includes("/proc/boot")) {
          hasPathProcBoot = true;
          continue;
        }
        const parts = strippedLine.split(/\s+/);
        const cmd = parts[0];
        const cmdBase = baseName(cmd);
        if (cmdBase === "tracelogger" && !hasTracelogger) {
          hasTracelogger = true;
          traceloggerLoc = { line: lineNo, col: raw.indexOf(trimmed) + 1 };
        }
        if (cmdBase === "chmod" && parts.some((a) => a === "0777" || a === "777" || a === "a+rwx")) {
          add(
            "QNX8-SEC-001",
            "error",
            'bootstrap script invokes "chmod" with permissive mode 0777',
            "Avoid world-writable permissions in [+script]; use strict modes (0755/0644) and secpol rules.",
            lineNo,
            raw.indexOf(trimmed) + 1
          );
        }
        if (
          inBlock === "+script" &&
          !hasPathProcBoot &&
          !cmd.startsWith("/") &&
          !["display_msg", "waitfor", "reopen", "seedres", "umask", "echo"].includes(cmdBase)
        ) {
          add(
            "QNX8-IFS-003",
            "warning",
            `command "${cmd}" invoked before PATH=/proc/boot is configured in [+script]`,
            `Set PATH=/proc/boot (or invoke /proc/boot/${cmdBase}) near the top of [+script].`,
            lineNo,
            raw.indexOf(trimmed) + 1
          );
        }
        if (
          (cmdBase.startsWith("io-sock") || cmdBase.startsWith("devc-") || cmdBase.startsWith("devb-")) &&
          !parts.includes("-u") &&
          !parts.some((a) => a.startsWith("-U")) &&
          (lineUID === "" || lineUID === "0")
        ) {
          privSvcs.push({ name: cmd, line: lineNo, col: raw.indexOf(trimmed) + 1 });
        }
        continue;
      }

      if (strippedLine.includes("{")) {
        inBlock = "inline_file";
        continue;
      }

      if (isLink) {
        const [dest, src] = strippedLine.split("=").map((s) => s.trim());
        links.push({ dest, target: src || "", line: lineNo, col: raw.indexOf("[") + 1 });
        const nd = normalizeDest(dest);
        stagedDests.set(nd, lineNo);
        stagedBase.add(baseName(nd));
        continue;
      }

      const [rawDest] = strippedLine.split("=").map((s) => s.trim());
      if (!rawDest) continue;
      const norm = normalizeDest(rawDest);
      const bName = baseName(norm);
      if (bName === "tracelogger" && !hasTracelogger) {
        hasTracelogger = true;
        traceloggerLoc = { line: lineNo, col: 1 };
      }
      if (bName.startsWith("libc.so")) hasLibc = true;
      if (bName.startsWith("libm.so")) hasLibm = true;
      if (!bName.includes(".so") && !bName.startsWith("startup-") && !bName.startsWith("procnto") && !bName.includes("secpol")) {
        if (!hasUserBinary) {
          hasUserBinary = true;
          firstBinLoc = { line: lineNo, col: 1 };
        }
        if (/lidar|motor|fusion|nav|telemetry|sensor|rt_demo/.test(bName.toLowerCase())) {
          hasMathConsumer = true;
        }
      }
      if (stagedDests.has(norm)) {
        add(
          "QNX8-IFS-001",
          "error",
          `duplicate boot image destination "${norm}" (first defined at line ${stagedDests.get(norm)})`,
          "Remove or rename the duplicate destination path so mkifs image layout remains deterministic.",
          lineNo,
          1
        );
      } else {
        stagedDests.set(norm, lineNo);
        stagedBase.add(bName);
      }
    }

    if (hasTracelogger && !hasInstrKernel) {
      add(
        "QNX8-TRACE-001",
        "error",
        "tracelogger or kernel tracing configured without an instrumented kernel (procnto-smp-instr / procnto-instr)",
        "Switch the microkernel binary in [.bootstrap] to procnto-smp-instr so .kev trace events can be captured.",
        traceloggerLoc.line,
        traceloggerLoc.col
      );
    }

    if (!hasSecpol) {
      if (privSvcs.length > 0) {
        for (const svc of privSvcs) {
          add(
            "QNX8-SEC-002",
            "warning",
            `service "${svc.name}" runs without QNX 8.0 secpol enforcement or non-root uid/gid drop`,
            "Bundle compiled security policy via secpolpush and drop privileges with [uid=... gid=...] or on -u.",
            svc.line,
            svc.col
          );
        }
      } else {
        add(
          "QNX8-SEC-002",
          "warning",
          "no QNX 8.0 security policy (secpol / secpolpush) detected in boot image",
          "Add compiled secpol rules and enable secpol enforcement in [+script].",
          1,
          1
        );
      }
    }

    for (const lnk of links) {
      const nt = normalizeDest(lnk.target);
      const bt = baseName(nt);
      if (!lnk.target || (!stagedDests.has(nt) && !stagedBase.has(bt) && !nt.startsWith("/proc/boot/procnto"))) {
        add(
          "QNX8-IFS-002",
          "error",
          `dangling [type=link] "${lnk.dest}" -> "${lnk.target}": target is not staged in the boot image`,
          "Stage the target binary/library in the buildfile or update the link target path.",
          lnk.line,
          lnk.col
        );
      }
    }

    if (hasUserBinary && !hasAutoso) {
      if (!hasLibc) {
        add(
          "QNX8-IFS-003",
          "warning",
          "user binaries staged in boot image without explicit libc.so or [autoso]",
          "Add libc.so or enable [autoso] for automatic shared object resolution.",
          firstBinLoc.line,
          firstBinLoc.col
        );
      }
      if (hasMathConsumer && !hasLibm) {
        add(
          "QNX8-IFS-003",
          "warning",
          "control/telemetry/sensor binaries staged without libm.so or [autoso]",
          "Stage libm.so alongside libc.so so floating-point math dependencies resolve at boot.",
          firstBinLoc.line,
          firstBinLoc.col
        );
      }
    }

    const errors = diagnostics.filter((d) => d.severity === "error").length;
    const warnings = diagnostics.filter((d) => d.severity === "warning").length;

    return {
      file: fileName,
      arch,
      errors,
      warnings,
      total: diagnostics.length,
      diagnostics,
    };
  }

  function buildSARIF(summary) {
    return {
      $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "NeutrinoScope ifs-lint",
              informationUri: "https://github.com/wwwaang3/neutrinoscope-qnx8",
              version: "1.0.0",
              rules: CATALOG.map((r) => ({
                id: r.id,
                name: r.name,
                shortDescription: { text: r.name },
                fullDescription: { text: r.description },
                defaultConfiguration: { level: r.severity },
              })),
            },
          },
          results: summary.diagnostics.map((d) => ({
            ruleId: d.ruleId,
            level: d.severity,
            message: { text: `${d.message} Remediation: ${d.remediation}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: d.file || "qnx8.build" },
                  region: { startLine: d.line, startColumn: d.column },
                },
              },
            ],
          })),
        },
      ],
    };
  }

  global.NeutrinoIFS = {
    lintBuildFile,
    buildSARIF,
  };
})(window);
