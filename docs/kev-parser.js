// NeutrinoScope client-side QNX tracelogger binary .kev parser & RTOS analyzer.
// Matches internal/kev/format.go, parser.go, and analyzer.go byte-for-byte.

(function (global) {
  const STRUCT_SIMPLE = 0;
  const STRUCT_CB = 1;
  const STRUCT_CC = 2;
  const STRUCT_CE = 3;

  const CLASS_CONTROL = 0;
  const CLASS_INTENTER = 2;
  const CLASS_INTEXIT = 3;
  const CLASS_THREAD = 5;
  const CLASS_COMM = 6;
  const CLASS_SYSTEM = 7;

  const EV_CONTROL_TIME = 1;
  const EV_TH_CREATE = 1;
  const EV_TH_DESTROY = 2;
  const EV_TH_READY = 3;
  const EV_TH_RUNNING = 4;
  const EV_TH_DEAD = 5;
  const EV_TH_BLOCKED_MUTEX = 6;
  const EV_TH_BLOCKED_SEND = 7;
  const EV_TH_BLOCKED_RECEIVE = 8;
  const EV_TH_BLOCKED_REPLY = 9;
  const EV_TH_MUTEX_ACQUIRE = 10;
  const EV_TH_MUTEX_RELEASE = 11;

  const EV_COMM_MSG_SEND = 1;
  const EV_COMM_MSG_RECEIVE = 2;
  const EV_COMM_MSG_REPLY = 3;

  const EV_SYS_THREAD_NAME = 1;
  const EV_SYS_MUTEX_NAME = 2;

  const POLICIES = ["SCHED_OTHER", "SCHED_FIFO", "SCHED_RR", "SCHED_SPORADIC"];

  function base64ToUint8Array(b64) {
    const bin = atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      arr[i] = bin.charCodeAt(i);
    }
    return arr;
  }

  function decodeNullTermASCII(words) {
    let out = "";
    for (const w of words) {
      for (let b = 0; b < 4; b++) {
        const ch = (w >>> (b * 8)) & 0xff;
        if (ch === 0) return out;
        out += String.fromCharCode(ch);
      }
    }
    return out;
  }

  function round2(n) {
    return Math.round(n * 100) / 100;
  }

  function percentile(sorted, p) {
    if (sorted.length === 0) return 0;
    if (sorted.length === 1) return sorted[0];
    const rank = (p / 100) * (sorted.length - 1);
    const lo = Math.floor(rank);
    const hi = Math.ceil(rank);
    if (lo === hi) return sorted[lo];
    return sorted[lo] + (rank - lo) * (sorted[hi] - sorted[lo]);
  }

  function indexOfASCII(bytes, needle, from = 0) {
    const target = Array.from(needle, (c) => c.charCodeAt(0));
    outer: for (let i = from; i <= bytes.length - target.length; i++) {
      for (let j = 0; j < target.length; j++) {
        if (bytes[i + j] !== target[j]) continue outer;
      }
      return i;
    }
    return -1;
  }

  function parseKEVBytes(uint8Bytes) {
    if (!uint8Bytes || uint8Bytes.length === 0) {
      throw new Error("Empty .kev buffer");
    }

    const beginIdx = indexOfASCII(uint8Bytes, "TRACE_HEADER_BEGIN", 0);
    if (beginIdx < 0) {
      throw new Error("Invalid .kev header: missing TRACE_HEADER_BEGIN");
    }
    const endIdx = indexOfASCII(uint8Bytes, "TRACE_HEADER_END", beginIdx);
    if (endIdx < 0) {
      throw new Error("Corrupt .kev header: missing TRACE_HEADER_END");
    }

    let payloadStart = endIdx + "TRACE_HEADER_END".length;
    if (uint8Bytes[payloadStart] === 13) payloadStart++;
    if (uint8Bytes[payloadStart] === 10) payloadStart++;

    const headerText = new TextDecoder("utf-8").decode(
      uint8Bytes.subarray(beginIdx, endIdx + "TRACE_HEADER_END".length)
    );
    const header = { rawFields: {} };
    for (const rawLine of headerText.replace(/\r\n/g, "\n").split("\n")) {
      const line = rawLine.trim();
      const sep = line.indexOf("::");
      if (sep < 0) continue;
      const key = line.slice(0, sep).trim();
      const val = line.slice(sep + 2).trim();
      header.rawFields[key] = val;
      if (key === "TRACE_FILE_NAME") header.fileName = val;
      if (key === "TRACE_DATE") header.date = val;
      if (key === "TRACE_LITTLE_ENDIAN") header.littleEndian = val.toUpperCase() === "TRUE";
      if (key === "TRACE_ENCODING") header.encoding = val;
      if (key === "TRACE_CYCLES_PER_SEC") header.cyclesPerSec = Number(val);
      if (key === "TRACE_CPU_NUM") header.cpuNum = Number(val);
      if (key === "TRACE_SYSNAME") header.sysName = val;
      if (key === "TRACE_NODENAME") header.nodeName = val;
      if (key === "TRACE_SYS_RELEASE") header.sysRelease = val;
      if (key === "TRACE_MACHINE") header.machine = val;
      if (key === "TRACE_SYSPAGE_LEN") header.syspageLen = Number(val) || 0;
      if (key === "TRACE_TRACELOGGER_ARGS") header.traceloggerArgs = val;
    }

    if (!header.cyclesPerSec || !header.cpuNum) {
      throw new Error("Missing TRACE_CYCLES_PER_SEC or TRACE_CPU_NUM in header");
    }
    if (!header.littleEndian) {
      throw new Error("Only little-endian .kev traces are supported");
    }

    const streamOffset = payloadStart + header.syspageLen;
    if (streamOffset > uint8Bytes.length) {
      throw new Error("Truncated .kev syspage region");
    }
    const streamLen = uint8Bytes.length - streamOffset;
    if (streamLen === 0 || streamLen % 16 !== 0) {
      throw new Error("Corrupt .kev event stream: byte length must be a non-zero multiple of 16");
    }

    const dv = new DataView(uint8Bytes.buffer, uint8Bytes.byteOffset + streamOffset, streamLen);
    const rawCount = streamLen / 16;
    const epochs = new Map();
    const lastLow = new Map();
    const combines = new Map();
    const events = [];
    let firstCycles = null;
    let maxCycles = 0n;
    const cps = BigInt(header.cyclesPerSec);

    function resolveCycles(cpu, lowU32) {
      const prev = lastLow.get(cpu);
      if (prev !== undefined && lowU32 < prev) {
        epochs.set(cpu, (epochs.get(cpu) || 0) + 1);
      }
      lastLow.set(cpu, lowU32);
      return (BigInt(epochs.get(cpu) || 0) << 32n) | BigInt(lowU32 >>> 0);
    }

    function cyclesToUs(delta) {
      const ns = Number((delta * 1000000000n) / cps);
      return ns / 1000.0;
    }

    for (let i = 0; i < rawCount; i++) {
      const off = i * 16;
      const hdrWord = dv.getUint32(off, true);
      const d0 = dv.getUint32(off + 4, true);
      const d1 = dv.getUint32(off + 8, true);
      const d2 = dv.getUint32(off + 12, true);

      const st = (hdrWord >>> 30) & 0x3;
      const cpu = (hdrWord >>> 24) & 0x3f;
      const cls = (hdrWord >>> 10) & 0x3f;
      const ev = hdrWord & 0x3ff;

      if (st === STRUCT_SIMPLE && cls === CLASS_CONTROL && ev === EV_CONTROL_TIME) {
        epochs.set(cpu, d1);
        lastLow.set(cpu, d0);
        const c = (BigInt(d1) << 32n) | BigInt(d0 >>> 0);
        if (firstCycles === null) firstCycles = c;
        if (c > maxCycles) maxCycles = c;
        continue;
      }

      if (st === STRUCT_SIMPLE) {
        const cycles = resolveCycles(cpu, d0);
        if (firstCycles === null) firstCycles = cycles;
        if (cycles > maxCycles) maxCycles = cycles;
        events.push({
          cpu,
          cls,
          ev,
          timestampUs: cyclesToUs(cycles - firstCycles),
          words: [d1, d2],
        });
      } else if (st === STRUCT_CB) {
        const cycles = resolveCycles(cpu, d0);
        if (firstCycles === null) firstCycles = cycles;
        if (cycles > maxCycles) maxCycles = cycles;
        combines.set(cpu, { cls, ev, cycles, words: [d1, d2] });
      } else if (st === STRUCT_CC) {
        const pending = combines.get(cpu);
        if (!pending) throw new Error("Orphan combine continuation in .kev stream");
        pending.words.push(d0, d1, d2);
      } else if (st === STRUCT_CE) {
        const pending = combines.get(cpu);
        if (!pending) throw new Error("Orphan combine end in .kev stream");
        pending.words.push(d0, d1, d2);
        events.push({
          cpu,
          cls: pending.cls,
          ev: pending.ev,
          timestampUs: cyclesToUs(pending.cycles - firstCycles),
          words: pending.words,
        });
        combines.delete(cpu);
      }
    }

    const durationUs = firstCycles !== null && maxCycles >= firstCycles ? cyclesToUs(maxCycles - firstCycles) : 0;
    return { header, headerText, rawCount, events, durationUs };
  }

  function analyzeKEV(parsed, isrThresholdUs = 50.0) {
    const threads = new Map();
    const mutexNames = new Map();
    const mutexOwners = new Map();
    const activeMutexWaits = new Map();
    const waitForEdges = new Map();
    const waitEdgeLabels = new Map();
    const cpuRunning = new Map();
    const isrStacks = new Map();
    const isrDurs = new Map();
    const pendingRPC = new Map();
    const rpcDurs = [];
    const timeline = [];
    const inversions = [];

    function tKey(pid, tid) {
      return `p${pid}:t${tid}`;
    }

    function ensureThread(pid, tid) {
      const k = tKey(pid, tid);
      let tr = threads.get(k);
      if (!tr) {
        tr = {
          key: k,
          pid,
          tid,
          name: k,
          priority: 0,
          policy: "SCHED_OTHER",
          dispatches: 0,
          runningUs: 0,
          blockedUs: 0,
          finalState: "INIT",
          state: "INIT",
          stateStart: 0,
          runStart: 0,
          isRunning: false,
          lastCpu: 0,
        };
        threads.set(k, tr);
      }
      return tr;
    }

    function isBlocked(st) {
      return st === "BLOCKED_MUTEX" || st === "SEND" || st === "RECEIVE" || st === "REPLY";
    }

    function stopCPU(cpu, nowUs) {
      const prevKey = cpuRunning.get(cpu);
      if (!prevKey) return;
      const prev = threads.get(prevKey);
      if (prev && prev.isRunning) {
        if (nowUs >= prev.runStart) {
          prev.runningUs += nowUs - prev.runStart;
          timeline.push({
            cpu,
            kind: "RUNNING",
            thread: prev.name,
            priority: prev.priority,
            startUs: round2(prev.runStart),
            endUs: round2(nowUs),
          });
        }
        prev.isRunning = false;
      }
      cpuRunning.set(cpu, "");
    }

    function setBlocked(tr, state, nowUs) {
      if (isBlocked(tr.state) && nowUs >= tr.stateStart) {
        tr.blockedUs += nowUs - tr.stateStart;
      }
      tr.state = state;
      tr.stateStart = nowUs;
      tr.finalState = state;
    }

    for (const ev of parsed.events) {
      if (ev.cls === CLASS_SYSTEM) {
        if (ev.ev === EV_SYS_THREAD_NAME && ev.words.length >= 2) {
          const pid = (ev.words[0] >>> 16) & 0xffff;
          const tid = ev.words[0] & 0xffff;
          const pol = (ev.words[1] >>> 24) & 0xff;
          const prio = (ev.words[1] >>> 16) & 0xff;
          const tr = ensureThread(pid, tid);
          if (prio > 0) tr.priority = prio;
          tr.policy = POLICIES[pol] || "SCHED_OTHER";
          const name = decodeNullTermASCII(ev.words.slice(2));
          if (name) tr.name = name;
        } else if (ev.ev === EV_SYS_MUTEX_NAME && ev.words.length >= 2) {
          const mid = ev.words[0] & 0xffff;
          const mName = decodeNullTermASCII(ev.words.slice(1));
          if (mName) mutexNames.set(mid, mName);
        }
      } else if (ev.cls === CLASS_INTENTER) {
        const stack = isrStacks.get(ev.cpu) || [];
        stack.push({ irq: ev.words[0], enterUs: ev.timestampUs });
        isrStacks.set(ev.cpu, stack);
      } else if (ev.cls === CLASS_INTEXIT) {
        const stack = isrStacks.get(ev.cpu) || [];
        if (stack.length > 0) {
          const top = stack.pop();
          const dur = Math.max(0, ev.timestampUs - top.enterUs);
          const arr = isrDurs.get(top.irq) || [];
          arr.push(dur);
          isrDurs.set(top.irq, arr);
          timeline.push({
            cpu: ev.cpu,
            kind: "ISR",
            thread: `IRQ ${top.irq}`,
            startUs: round2(top.enterUs),
            endUs: round2(ev.timestampUs),
          });
        }
      } else if (ev.cls === CLASS_THREAD) {
        const pid = (ev.words[0] >>> 16) & 0xffff;
        const tid = ev.words[0] & 0xffff;
        const pol = (ev.words[1] >>> 24) & 0xff;
        const prio = (ev.words[1] >>> 16) & 0xff;
        const target = ev.words[1] & 0xffff;
        const tr = ensureThread(pid, tid);
        if (prio > 0) tr.priority = prio;
        tr.policy = POLICIES[pol] || "SCHED_OTHER";
        tr.lastCpu = ev.cpu;

        if (ev.ev === EV_TH_CREATE || ev.ev === EV_TH_READY) {
          if (isBlocked(tr.state) && ev.timestampUs >= tr.stateStart) {
            tr.blockedUs += ev.timestampUs - tr.stateStart;
          }
          tr.state = "READY";
          tr.stateStart = ev.timestampUs;
          tr.finalState = "READY";
        } else if (ev.ev === EV_TH_RUNNING) {
          if (isBlocked(tr.state) && ev.timestampUs >= tr.stateStart) {
            tr.blockedUs += ev.timestampUs - tr.stateStart;
          }
          stopCPU(ev.cpu, ev.timestampUs);
          tr.state = "RUNNING";
          tr.stateStart = ev.timestampUs;
          tr.runStart = ev.timestampUs;
          tr.isRunning = true;
          tr.dispatches++;
          tr.finalState = "RUNNING";
          cpuRunning.set(ev.cpu, tr.key);

          for (const wait of activeMutexWaits.values()) {
            const hi = threads.get(wait.highKey);
            const lo = threads.get(wait.lowKey);
            if (hi && lo && tr.key !== lo.key && tr.key !== hi.key && tr.priority > lo.priority && tr.priority < hi.priority) {
              if (!wait.inPreempt) {
                wait.inPreempt = true;
                wait.medKey = tr.key;
                wait.medPrio = tr.priority;
              }
            }
          }
        } else if (ev.ev === EV_TH_DEAD || ev.ev === EV_TH_DESTROY) {
          if (cpuRunning.get(ev.cpu) === tr.key) stopCPU(ev.cpu, ev.timestampUs);
          setBlocked(tr, "DEAD", ev.timestampUs);
        } else if (ev.ev === EV_TH_MUTEX_ACQUIRE) {
          mutexOwners.set(target, { ownerKey: tr.key, acquireUs: ev.timestampUs });
          waitForEdges.delete(tr.key);
          waitEdgeLabels.delete(tr.key);
        } else if (ev.ev === EV_TH_BLOCKED_MUTEX) {
          if (cpuRunning.get(ev.cpu) === tr.key) stopCPU(ev.cpu, ev.timestampUs);
          setBlocked(tr, "BLOCKED_MUTEX", ev.timestampUs);
          const hold = mutexOwners.get(target);
          if (hold && hold.ownerKey !== tr.key) {
            const owner = threads.get(hold.ownerKey);
            waitForEdges.set(tr.key, hold.ownerKey);
            waitEdgeLabels.set(tr.key, mutexNames.get(target) || `mtx#0x${target.toString(16)}`);
            if (owner && tr.priority > owner.priority) {
              activeMutexWaits.set(tr.key, {
                highKey: tr.key,
                lowKey: hold.ownerKey,
                mutexId: target,
                blockUs: ev.timestampUs,
                inPreempt: false,
                medKey: "",
                medPrio: 0,
              });
            }
          }
        } else if (ev.ev === EV_TH_MUTEX_RELEASE) {
          for (const [hKey, wait] of activeMutexWaits.entries()) {
            if (wait.mutexId === target && wait.lowKey === tr.key) {
              if (wait.inPreempt) {
                const hi = threads.get(wait.highKey);
                const lo = threads.get(wait.lowKey);
                const med = threads.get(wait.medKey);
                const mName = mutexNames.get(wait.mutexId) || `mtx#0x${wait.mutexId.toString(16)}`;
                const dur = round2(ev.timestampUs - wait.blockUs);
                inversions.push({
                  mutexName: mName,
                  highThread: hi.name,
                  highPriority: hi.priority,
                  mediumThread: med ? med.name : wait.medKey,
                  mediumPriority: wait.medPrio,
                  lowThread: lo.name,
                  lowPriority: lo.priority,
                  startUs: round2(wait.blockUs),
                  endUs: round2(ev.timestampUs),
                  durationUs: dur,
                });
                timeline.push({
                  cpu: lo.lastCpu,
                  kind: "INVERSION_WINDOW",
                  thread: hi.name,
                  startUs: round2(wait.blockUs),
                  endUs: round2(ev.timestampUs),
                  label: `INVERSION ${mName} (${dur} us)`,
                });
              }
              activeMutexWaits.delete(hKey);
            }
          }
          const hold = mutexOwners.get(target);
          if (hold && hold.ownerKey === tr.key) mutexOwners.delete(target);
        } else if (ev.ev === EV_TH_BLOCKED_SEND) {
          if (cpuRunning.get(ev.cpu) === tr.key) stopCPU(ev.cpu, ev.timestampUs);
          setBlocked(tr, "SEND", ev.timestampUs);
        } else if (ev.ev === EV_TH_BLOCKED_RECEIVE) {
          if (cpuRunning.get(ev.cpu) === tr.key) stopCPU(ev.cpu, ev.timestampUs);
          setBlocked(tr, "RECEIVE", ev.timestampUs);
        } else if (ev.ev === EV_TH_BLOCKED_REPLY) {
          if (cpuRunning.get(ev.cpu) === tr.key) stopCPU(ev.cpu, ev.timestampUs);
          setBlocked(tr, "REPLY", ev.timestampUs);
        }
      } else if (ev.cls === CLASS_COMM) {
        const spid = (ev.words[0] >>> 16) & 0xffff;
        const stid = ev.words[0] & 0xffff;
        const dpid = (ev.words[1] >>> 16) & 0xffff;
        const dmeta = ev.words[1] & 0xffff;
        const srcKey = tKey(spid, stid);
        ensureThread(spid, stid);
        if (ev.ev === EV_COMM_MSG_SEND) {
          const dstKey = tKey(dpid, dmeta);
          if (dmeta > 0) {
            ensureThread(dpid, dmeta);
            waitForEdges.set(srcKey, dstKey);
            waitEdgeLabels.set(srcKey, "MsgSend");
          }
          pendingRPC.set(srcKey, ev.timestampUs);
        } else if (ev.ev === EV_COMM_MSG_REPLY) {
          const cKey = tKey(dpid, dmeta);
          if (pendingRPC.has(cKey)) {
            const dur = ev.timestampUs - pendingRPC.get(cKey);
            if (dur >= 0) rpcDurs.push(dur);
            pendingRPC.delete(cKey);
          }
          waitForEdges.delete(cKey);
          waitEdgeLabels.delete(cKey);
        }
      }
    }

    for (const cpu of cpuRunning.keys()) {
      stopCPU(cpu, parsed.durationUs);
    }
    for (const tr of threads.values()) {
      if (isBlocked(tr.state) && parsed.durationUs >= tr.stateStart) {
        tr.blockedUs += parsed.durationUs - tr.stateStart;
      }
    }

    // Deadlock cycle detection
    const deadlocks = [];
    const visited = new Map();
    const seenCanon = new Set();
    for (const start of Array.from(waitForEdges.keys()).sort()) {
      if (visited.get(start)) continue;
      const path = [];
      const pos = new Map();
      let cur = start;
      while (cur) {
        if (visited.get(cur) === 2) break;
        if (pos.has(cur)) {
          const cyc = path.slice(pos.get(cur)).concat([cur]);
          const core = cyc.slice(0, -1);
          const minIdx = core.reduce((best, val, idx, arr) => (val < arr[best] ? idx : best), 0);
          const canon = core.slice(minIdx).concat(core.slice(0, minIdx)).join(",");
          if (!seenCanon.has(canon)) {
            seenCanon.add(canon);
            const names = cyc.map((k) => (threads.get(k) ? threads.get(k).name : k));
            deadlocks.push({
              nodes: names,
              detail: `wait-for cycle detected: ${names.join(" -> ")}`,
            });
          }
          break;
        }
        visited.set(cur, 1);
        pos.set(cur, path.length);
        path.push(cur);
        cur = waitForEdges.get(cur);
      }
      for (const node of path) visited.set(node, 2);
    }

    const totalCpuUs = parsed.durationUs * Math.max(parsed.header.cpuNum, 1);
    const threadList = Array.from(threads.values())
      .map((tr) => ({
        key: tr.key,
        pid: tr.pid,
        tid: tr.tid,
        name: tr.name,
        priority: tr.priority,
        policy: tr.policy,
        dispatches: tr.dispatches,
        runningUs: round2(tr.runningUs),
        cpuSharePct: totalCpuUs > 0 ? round2((tr.runningUs / totalCpuUs) * 100) : 0,
        blockedUs: round2(tr.blockedUs),
        finalState: tr.finalState,
      }))
      .sort((a, b) => b.runningUs - a.runningUs || a.key.localeCompare(b.key));

    rpcDurs.sort((a, b) => a - b);
    const ipcLatency = {
      completedRPCs: rpcDurs.length,
      pendingRPCs: pendingRPC.size,
      minUs: rpcDurs.length ? round2(rpcDurs[0]) : 0,
      p50Us: round2(percentile(rpcDurs, 50)),
      p95Us: round2(percentile(rpcDurs, 95)),
      p99Us: round2(percentile(rpcDurs, 99)),
      maxUs: rpcDurs.length ? round2(rpcDurs[rpcDurs.length - 1]) : 0,
    };

    const isrStats = [];
    let maxISR = 0;
    for (const [irq, durs] of Array.from(isrDurs.entries()).sort((a, b) => a[0] - b[0])) {
      const minD = Math.min(...durs);
      const maxD = Math.max(...durs);
      const avgD = durs.reduce((s, v) => s + v, 0) / durs.length;
      const spikes = durs.filter((d) => d > isrThresholdUs).length;
      if (maxD > maxISR) maxISR = maxD;
      isrStats.push({
        irq,
        count: durs.length,
        minDurationUs: round2(minD),
        avgDurationUs: round2(avgD),
        maxDurationUs: round2(maxD),
        spikes,
      });
    }

    const healthy = inversions.length === 0 && deadlocks.length === 0 && isrStats.every((s) => s.spikes === 0);

    return {
      header: parsed.header,
      headerText: parsed.headerText,
      rawCount: parsed.rawCount,
      decodedEvents: parsed.events.length,
      durationUs: round2(parsed.durationUs),
      isrThresholdUs,
      healthy,
      threads: threadList,
      priorityInversions: inversions,
      deadlockCycles: deadlocks,
      ipcLatency,
      isrStats,
      maxISRLatencyUs: round2(maxISR),
      timeline,
    };
  }

  global.NeutrinoKEV = {
    base64ToUint8Array,
    parseKEVBytes,
    analyzeKEV,
  };
})(window);
