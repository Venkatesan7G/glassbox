> **Note for readers of this copy:** this is the public copy of the design. It
> mentions `docs/STATUS.md` and review files that are kept in the private
> repository and are not published here.

# glassbox — Design Data Sheet

*Working name. Status: design. Single source of truth for builders and the spec checker.*

---

## 0. How to use this document

- Every requirement below is numbered (e.g. `SEC-3`). Code, tests and reviews reference these IDs.
- **MUST** = required for the phase to pass review. **SHOULD** = expected unless STATUS.md records why not.
- If code and this document disagree, the document wins until it is deliberately changed (record the change in `docs/STATUS.md` → Decisions).

---

## 1. Identity

**One line:** Run any app on your own Linux machine in a sealed, see-through box — no images, full control, and a tested recipe to take it anywhere.

**What it is:** a small service that runs each app in its own isolated box built from what is already installed on the machine (runtimes, libraries, GPU drivers). Each box gets its own filesystem view, network, ports and resource limits. It sees nothing it wasn't allowed, everything it does is recorded and shown, and it disappears cleanly when deleted. Every successful run produces a verified run spec that can be exported to Docker, Nix, lockfiles or another glassbox machine.

**What it is not:** Kubernetes or a cluster orchestrator · a cloud platform · multi-tenant hosting for strangers' code · a database or compose manager · a replacement for teams shipping images to many clouds.

**Who it is for (priority order):**
1. Solo developers and small teams running several apps on one server or VPS
2. Edge and GPU machines that need the host's own driver stack
3. Anyone running code they didn't fully write (downloaded tools, AI-generated apps)

**Core idea:** the sandbox is a commodity. The product is the transparency layer on top of it.

---

## 2. What it does

| Capability | User experience |
|---|---|
| Run | Point at a folder or binary; runtime, start command and port are detected |
| Isolate | Own files, processes, network and ports; sees nothing else by default |
| Observe | Every file opened, connection made, resource used is recorded |
| Propose | Observed behavior becomes a plain-language permission list |
| Approve | Allow, redirect or deny; sensitive access always needs a human |
| Seal | Approved behavior becomes enforced policy; everything else denied |
| Record | Every run updates a draft run spec automatically |
| Verify | Spec rebuilt in a clean box and health-checked before it is trusted |
| Export | Dockerfile/OCI, Nix, language lockfiles, devcontainer, another server |
| Explain | Every failure has a reason and a suggested fix |
| Clean up | Deleting removes everything except declared data and the last run record |

**Core flow:** observe → propose → approve → seal → verify → export.

---

## 3. The five promises

### Secure
- SEC-1 MUST: a new box sees only its closure, a synthesized `/etc`, and private temp space.
- SEC-2 MUST: root inside a box maps to an unprivileged UID outside (user namespace).
- SEC-3 MUST: all capabilities dropped, `no_new_privs` set, default seccomp profile applied, Landlock ruleset applied where the kernel supports it.
- SEC-4 MUST: default seccomp denies `io_uring_*`, unprivileged `bpf`, `userfaultfd`, `keyctl`, `perf_event_open`, `mount`, `ptrace`.
- SEC-5 MUST: glassbox never modifies host security settings (sysctl, limits, core dump config, LSM policy). It may read and report them.
- SEC-6 MUST: the core listens only on a local Unix socket. No TCP listener in core.
- SEC-7 MUST: agents (API role "agent") can never approve sensitive or isolation-breaking grants.
- SEC-8 MUST: if a sandbox cannot be fully built as requested, the box does not start (fail closed) and an event explains why.

### Transparent
- TRN-1 MUST: every enforcement decision produces an event with a plain-language reason.
- TRN-2 MUST: every box shows its isolation tier; a weaker-than-intended tier is visible (badge + history).
- TRN-3 MUST: every grant is logged with who approved it and when.
- TRN-4 MUST: isolation-breaking grants permanently mark the box `unconfined`.

### Fast
- FST-1 SHOULD: namespace-tier box start < 100 ms excluding app startup (measure and record).
- FST-2 MUST: logging never blocks the app (buffer, batch, count drops).
- FST-3 SHOULD: core idle RSS < 50 MB (measure and record).

### Usable by a first-time coder
- USE-1 MUST: `glassbox run .` works on a standard Python/Node/Go/Java project with zero config.
- USE-2 MUST: only five user-facing concepts: box, project, grant, seal, tier.
- USE-3 MUST: every warning is written in plain language with a suggested action.

### Honest about failure
- FAIL-1 MUST: every failure, including glassbox's own, produces an event and is shown in UI/CLI.
- FAIL-2 MUST: security components fail closed.
- FAIL-3 MUST: observability components fail visibly (apps keep running; UI shows what is unavailable since when).
- FAIL-4 MUST: lost data (log lines, metrics samples) is counted and shown, never silently dropped.

---

## 4. Architecture

```mermaid
flowchart TB
    subgraph Clients["Clients — no privileges"]
        UI["Web UI<br/>(Cockpit plugin)"]
        CLI["CLI"]
        AG["Agent API<br/>(MCP adapter)"]
    end

    subgraph Core["Core daemon — privileged, minimal"]
        SUP["Supervisor<br/>runs boxes, owns pipes"]
        POL["Policy engine<br/>grants, seal, specs"]
        EVT["Event bus<br/>no silent failures"]
        DB[("SQLite store<br/>WAL, per-project files")]
    end

    subgraph Plugins["Plugins — separate processes, removable"]
        ISO["Isolation drivers<br/>namespace · microVM · gVisor"]
        NET["Network module<br/>bridge · DNS · nftables"]
        OBS["Observers<br/>files · net · usage"]
        ADD["Add-ons<br/>health · logs · secrets · export"]
    end

    subgraph Project["Project network — one bridge, own DNS"]
        B1["Box: web<br/>namespace tier"]
        B2["Box: api<br/>namespace tier"]
        B3["Box: tool<br/>microVM inside box"]
    end

    subgraph Kernel["Linux kernel — already on the machine"]
        K1["Namespaces"]
        K2["cgroup v2"]
        K3["seccomp"]
        K4["Landlock"]
        K5["nftables"]
        K6["KVM"]
    end

    UI -- "Unix socket" --> Core
    CLI -- "Unix socket" --> Core
    AG -- "Unix socket (agent role)" --> Core
    SUP --- POL --- EVT --- DB
    Core -- "per-plugin Unix socket,<br/>versioned API" --> Plugins
    ISO --> Project
    NET --> Project
    OBS -. "events" .-> EVT
    Project --> Kernel
```

### 4.1 Components

| Component | Responsibility | Privilege |
|---|---|---|
| Web UI (Cockpit plugin) | Overview, box detail, logs, activity, specs, audit | None; logged-in Linux user |
| CLI | All operations from the terminal | None; calling user |
| Agent API (MCP) | Run, inspect, read events, request grants | None; agent role |
| Supervisor (core) | Start/stop boxes, own output pipes, restart with backoff | Privileged, minimal |
| Policy engine (core) | Grant classes, approvals, sealing, spec recording | Privileged, minimal |
| Event bus (core) | Collect every event; guarantee surfacing | Privileged, minimal |
| SQLite store (core) | Logs, events, metrics, run records, specs, audit | Written only by core |
| Isolation drivers | Namespace box; microVM (libkrun); gVisor fallback | Narrow capabilities for sandbox creation |
| Network module | Bridges, DNS, policy, egress, ingress | Network-admin capability only |
| Observers | File/network/syscall events; cgroup sampling | Read-only kernel event sources |
| Add-ons | Health checks, logs UI, secrets, cron, exporters | Unprivileged |

### 4.2 Connections

| From → To | Channel | Security |
|---|---|---|
| Browser → Cockpit | HTTPS | Cockpit login, TLS, Linux user permissions |
| UI / CLI → core | Local Unix socket | Socket file permissions + verified peer credentials (SO_PEERCRED) |
| Agent → core | Same socket via MCP adapter | Agent role; sensitive grants queued for a human |
| Core → plugins | One Unix socket per plugin, versioned API | Each plugin a separate sandboxed systemd service with declared capabilities |
| Supervisor → box | Process spawn + pipes | Sandbox fully built before the app's first instruction |
| Box → box | Project bridge | Only declared `needs:` edges; anti-spoofing on bridge |
| Box → internet | Project DNS + nftables set | Denied by default; allowed domains resolved into an nftables set |
| Internet → box | Host reverse proxy | Only declared hostnames/ports; automatic TLS |
| Box → host service | Bind-mounted Unix socket | One socket per grant; never all of `/run` |

### 4.3 Life of a box
1. **Check** — host and app compatibility; problems reported before starting.
2. **Resolve** — detect runtime, compute closure (packages, not single files), synthesize `/etc`.
3. **Build sandbox** — user/mount/PID/net/UTS/IPC namespaces, cgroup limits, seccomp, Landlock, caps dropped. MicroVM tier: libkrun VM started *inside* the box.
4. **Wire network** — veth to project bridge, IP, DNS name, policy rules.
5. **Run** — tiny init as PID 1 (reaps children, forwards signals); supervisor splits output.
6. **Observe** — events and usage to event bus; draft spec updated.
7. **Health** — checks run; failure → restart with backoff + event.
8. **Stop** — cgroup killed; namespaces, rules and DNS entry removed; last run record kept (default 24 h).

---

## 5. What we use vs what we build

| Need | Already available | We build |
|---|---|---|
| Process isolation | Linux namespaces | Box assembly |
| Resource limits | cgroup v2 | Presets, usage sampler |
| Syscall filtering | seccomp | Default profile |
| Filesystem fencing | Landlock, bind mounts, overlayfs | Closure resolver, synthesized `/etc` |
| Strong isolation | KVM + libkrun (alt: Firecracker, Cloud Hypervisor); gVisor | Tier selection, VM-in-box wiring |
| Networking | veth, Linux bridge, nftables | Project network module, DNS-driven egress |
| Service management | systemd (supervises core + plugins) | Box supervisor |
| Storage | SQLite (WAL, FTS5) | Schema, retention |
| Admin UI shell, login, TLS | Cockpit | One plugin |
| Crash info | Runtime flags (Python faulthandler, Go traces, Java `-XX:ErrorFile`, Node `--report-on-fatalerror`) | Auto flag setting per runtime |
| Dependency data | dpkg/rpm, lockfiles, Go build info, ELF headers | Closure resolver, spec recorder |
| Ingress TLS | Existing reverse proxy (e.g. Caddy) | Routing config |

**Rule (ARCH-1 MUST):** if the system already does it, use it. Write code only for what does not exist. Any new dependency is recorded in STATUS.md → Decisions with a reason.

---

## 6. Security model

### 6.1 Trust tiers (chosen by origin)

| Origin | Default tier | If unavailable |
|---|---|---|
| Own source, built here | Namespace box | — |
| Binary not built here, or AI-generated | MicroVM inside a namespace box | gVisor → stricter namespace profile (TRN-2 badge) |
| User setting "always microVM" | MicroVM for everything | Warn once |

The microVM runs **inside** the namespace box: the box decides what is visible; the VM adds a separate kernel. libkrun's virtio-fs sharing does not by itself stop a guest from reaching other directories on the same filesystem — the namespace box is the required host-side mount isolation.

### 6.2 Grant classes

| Class | Examples | Behavior |
|---|---|---|
| Safe | CA certs, tzdata, locales | Auto-allowed, logged |
| Neutral | Other system libs, `/opt` tools, an outbound domain | Allowed in dev; one-click approval to keep after seal |
| Sensitive | `~/.ssh`, `/etc/shadow`, other users' files, host sockets | Denied; explicit human approval with confirmation |
| Isolation-breaking | Docker socket, host network, `/`, `CAP_SYS_ADMIN` | Explicit approval only; box marked `unconfined` forever |

**Three outcomes:** redirect (private copy/substitute — preferred), grant, deny.

### 6.3 Threats

| Threat | Response |
|---|---|
| App reads host secrets | Closure-only mounts, synthesized `/etc`, sensitive class denied |
| Kernel exploit from a box | Hardened seccomp; microVM tier; kernel version check at startup |
| Compromised agent self-grants | SEC-7 |
| Attack on admin UI | No own network port (SEC-6); Cockpit handles login/TLS |
| Malicious plugin | Separate sandboxed processes; third-party plugins unprivileged |
| Network exfiltration | Egress default-deny, per-domain allow, every connection logged |
| Supply chain in builds | Build boxes: registry-only egress, no secrets, write only to output dir |
| Changing host security | Never (SEC-5) |
| Core dumps leaking memory | Not used on hardened hosts (CIS benchmarks restrict them); runtime crash reports instead |

---

## 7. Transparency and no silent failure

### 7.1 Event schema
Every event: `id, time, project, box, kind, reason (plain language), class, suggested_fix, requires_human, source_component`.

Kinds (initial): `denied.file`, `denied.network`, `denied.syscall`, `oom_killed`, `cpu_throttled`, `disk_quota`, `port.never_opened`, `dns.blocked`, `dns.nxdomain`, `health.failed`, `restarted`, `exited`, `tier.degraded`, `plugin.down`, `logs.lost`, `grant.approved`, `grant.revoked`, `spec.changed`, `spec.verified`, `spec.failed`, `core.error`.

### 7.2 Data store
- SQLite, WAL mode, at `/var/lib/glassbox/`. One writer (core), many readers.
- One DB file per project per day; retention = delete files.
- Size cap per project (default 500 MB); FTS5 on log lines.
- Batched writes ~1/s.
- Optional forward to journald/syslog.

### 7.3 Log pipeline
App stdout/stderr → supervisor → (a) live tail, (b) memory ring buffer → batched SQLite, (c) optional journald. Buffer full → drop + increment `logs.lost` counter (FAIL-4). App is never blocked (FST-2).

### 7.4 Crash records
On exit: exit code, signal, runtime, peak memory, OOM flag (from `memory.events`), last N log lines, any runtime crash report file. Kept 24 h by default.

---

## 8. Networking

- NET-1 MUST: one Linux bridge per project, private subnet from a pool; projects isolated.
- NET-2 MUST: each box has its own netns, IP, full port range.
- NET-3 MUST: built-in DNS on the bridge IP: `<box>`, `<box>.<project>.box`; replicas → multiple A records.
- NET-4 MUST: declared `needs:` edges compiled to nftables; everything else within a project denied.
- NET-5 MUST: egress denied by default; resolver answers only allowed domains and inserts their IPs into an nftables set with TTL.
- NET-6 MUST: ingress via one host reverse proxy (hostname → box:port, automatic TLS); DNAT for non-HTTP.
- NET-7 SHOULD: host services via bind-mounted Unix socket.
- NET-8 SHOULD: per-veth flow counters for the activity map.
- Out of scope: L7 retries, circuit breaking, traffic splitting. Later: WireGuard multi-node.

---

## 9. Run specs

| Stage | What happens | User involvement |
|---|---|---|
| Draft | Updated automatically after every run | None |
| Diff | Changes since last run highlighted | Glance |
| Verified | Rebuilt in a clean box from the spec alone + health check (on seal/export/deploy, or nightly) | Only on failure |
| Sealed | Pinned and enforced; closure snapshotted into content-addressed store | One click |

Example:

```yaml
# glassbox.spec — generated, verified ✓
app: api
arch: x86_64
runtime:
  python: 3.12.7
packages:
  flask: 3.0.3
  gunicorn: 22.0.0
system:
  - openssl 3.0.13
  - ca-certificates 2024.2
  - tzdata 2024a
run: gunicorn app:app -b 0.0.0.0:5000
listens: [5000]
egress: [api.stripe.com:443]
writes: [./data]
health: GET /healthz
resources_observed: { memory_peak: 142M, cpu_avg: 0.08 }
```

**Exports:** language lockfiles · Dockerfile/OCI (escape hatch) · Nix flake (best effort; mismatches flagged) · devcontainer · another glassbox server.

**Host drift:** sealed boxes run from their snapshot. Host security updates → notification + optional one-click rebase with health check and automatic rollback.

**Portability:** same arch → reuse matching files by hash, ship only missing. Different arch → re-resolve binaries by package identity; never ship binaries across architectures.

---

## 10. Modularity, plugins, reliability

### 10.1 Layers
- Core (not removable): supervisor, policy engine, event bus, SQLite store.
- Drivers (≥1 required): namespace; microVM and gVisor optional.
- Modules (default on): network, observers.
- Add-ons (optional): health, logs UI, secrets, cron, exporters.

### 10.2 Plugin contract
- PLG-1 MUST: separate process under systemd with its own sandboxing.
- PLG-2 MUST: manifest with name, version, API version, declared capabilities, emitted event kinds.
- PLG-3 MUST: talks to core only via its own Unix socket and the versioned API.
- PLG-4 MUST: reports health; unresponsive → `plugin.down` event.
- PLG-5 MUST: install/disable/remove without restarting boxes.
- PLG-6 MUST: only plugins shipped with core may hold privileges.

### 10.3 Reliability rules
- REL-1 MUST: boxes survive core restart and upgrade.
- REL-2 MUST: reconciliation loop — desired state (SQLite) vs actual, converge on start and periodically.
- REL-3 MUST: operations idempotent.
- REL-4 MUST: all durable state in SQLite.
- REL-5 MUST: no self-update; distributed via package repositories.

---

## 11. User experience

### 11.1 First-time walkthrough
1. Install package; open Cockpit → glassbox.
2. Compatibility check: green, with tier availability shown.
3. New app → choose folder.
4. Detected "Python 3.12, Flask, port 5000"; running; URL shown.
5. Amber event: "Your app tried to reach api.stripe.com. Allow?" → Allow.
6. Seal → spec verified in a clean box ✓.
7. Export → Dockerfile.

### 11.2 UI pages
Overview · Box detail · Logs · Activity map · Specs · Audit · Settings (plugins, tiers, retention).

### 11.3 CLI
```
glassbox check [path]
glassbox run .
glassbox ps
glassbox logs <box>
glassbox why <box>
glassbox grant <box> egress <domain>
glassbox seal <box>
glassbox spec verify|diff|export <box> --to dockerfile|nix|lockfile|devcontainer
glassbox rm <box>
```

### 11.4 Compatibility check
- Host: kernel version, cgroup v2, unprivileged userns policy, Landlock ABI, KVM, nftables, quota-capable filesystem.
- App: ELF (arch, static/dynamic, libs present, min glibc) · Go build info · Python `requires-python` + deps · JAR class version + JRE · `package.json` engines + native addons · existing spec.
- Output: ✅ / ⚠️ / ❌ with a fix per line.

### 11.5 Agent API
Run, inspect, events, `why`, request grants. Safe/neutral grants may be applied; sensitive grants queued for a human (SEC-7).

---

## 12. Scope

| Area | Status |
|---|---|
| Run, isolate, observe, seal | Core |
| Specs, verification, compatibility check | Core |
| Health checks, crash records | Core |
| Project networking | Core module |
| MicroVM / gVisor tiers | Optional drivers |
| Logs UI, exporters | Add-ons v1 |
| Secrets | Add-on v2 |
| Cron | Add-on, maybe |
| Multi-server | Later (specs + WireGuard) |
| Databases, compose, self-update | Out of scope |

Platforms: Linux x86_64 + arm64 production. macOS dev later (libkrun supports macOS/Apple silicon). Windows not planned.

---

## 13. Known limitations and risks
- Docker is good enough for most; the transparency layer must stand on its own.
- Tracing misses rare paths; mitigated by package-level closures + verification.
- Shared kernel: namespace tier is not a strong boundary for hostile code.
- Many cheap VPSes lack KVM.
- Kernel fragmentation (Landlock ABI, userns policy, cgroup setups).
- Competition: Docker Sandboxes, Coolify/Dokploy, Cloche/landrun, hosted sandboxes.
- Cockpit dependency for the first UI.
- A security incident would be fatal; external audit before 1.0.

---

## 14. Build plan

| Phase | Deliverable | Owner | Proves |
|---|---|---|---|
| 1 | Namespace box, supervisor, SQLite events/logs, `check run ps logs why` | builder-core | Boxes run; nothing fails silently |
| 2 | Project bridge, DNS, `needs:` policy, egress, ingress | builder-platform | Multi-service apps work |
| 3 | Grant classes, observe → propose → approve → seal | builder-core | Core promise |
| 4 | Cockpit plugin | builder-platform | First-time coders can use it |
| 5 | Specs: draft, diff, verify, Dockerfile export | builder-core + builder-platform (exporters) | Works anywhere |
| 6 | libkrun microVM driver, gVisor fallback | builder-platform | Untrusted code safe |
| 7 | Health, logs UI, Nix/lockfile exporters, then secrets | builder-platform | Everyday ops |


---

## 15. Done looks like
A developer's small VPS runs six apps. Cockpit shows each with health, CPU, memory and isolation badge. The activity map shows `web → api → db` and one outbound call to a payment provider. Overnight a host security update landed; glassbox rebased four sealed apps, health-checked them, and rolled one back — reason waiting in the event log. A downloaded tool runs in its own microVM; its report notes it tried to read SSH keys and was denied. Moving an app to an edge box ships only the missing pieces, verifies the spec there, and starts it. Nothing happened that the developer can't see, and nothing broke without saying why.

---

## References
- Borg, Omega, and Kubernetes (shared base image lesson, IP-per-pod lesson, tracing limits): https://cacm.acm.org/?p=78597
- Cockpit packages/plugins: https://cockpit-project.org/guide/latest/packages.html
- CIS "Ensure core dumps are restricted": https://tenable.com/audits/items/CIS_Debian_Linux_12_v1.0.1_L1_Server.audit:09a06e1a433c518cfcf9beeaf65ca298
- libkrun: https://github.com/containers/libkrun
- Firecracker specification: https://raw.githubusercontent.com/firecracker-microvm/firecracker/main/SPECIFICATION.md
- Landrun (Landlock CLI): https://github.com/Zouuup/landrun
- Cloche (closest primitive): https://pypi.org/project/cloche/
- Uber Kubernetes migration: https://www.uber.com/blog/migrating-ubers-compute-platform-to-kubernetes-a-technical-journey
- Cloudflare isolates: https://blog.cloudflare.com/cloud-computing-without-containers/
- Docker Sandboxes: https://www.docker.com/products/docker-sandboxes/