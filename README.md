# glassbox

**Run any app on your own Linux machine in a sealed, see-through box.**

glassbox is a runtime that isolates apps using what is already installed on the
host (Linux namespaces, cgroups v2, nftables), records what each app does, and
explains every block and failure in plain words. No images, no Dockerfiles.

> [!WARNING]
> **Working early version, not ready for everyday use.** Boxes, logs, events and
> the first commands (`check`, `run`, `ps`, `logs`, `why`) are built, tested and
> independently reviewed. Networking is built and in review. Permissions, the web
> interface and the stronger virtual-machine tier are not finished. Parts of this
> page describe the design, not what works today. See [Status](#status).
> *"glassbox" is a working name.*

> [!NOTE]
> **This repository is a snapshot.** glassbox is developed and tested in a private
> repository. This public copy is refreshed from it periodically (roughly twice a
> week), not on every change, so it can lag behind. Commit history here is not
> the full development history, and internal review notes are not published. The
> specification is in [docs/DESIGN.md](docs/DESIGN.md).

---

## Why

You download a tool, or an AI writes an app for you, and you run it on your
server. By default it can do whatever **you** can do:

- 📂 read your files, including SSH keys and passwords
- 🌐 send data anywhere on the internet
- 🧩 rely on things on your machine you don't know about
- 🤷 fail without telling you why

Containers help, but you first have to learn images, Dockerfiles, volumes and
networking, and they still don't tell you in plain words what your app is doing.

## What you get

| | |
|---|---|
| 🔒 **Sealed** | The app sees only what you allow |
| 🔍 **See-through** | Files opened, connections made and resources used are recorded as events |
| 💬 **Explained** | Every block and failure comes with a reason and a suggested fix |
| 📦 **Portable** | A tested recipe you can export to Docker, Nix or another server |

## How it works

```mermaid
flowchart LR
    A["👀 Observe<br/>watch the app"] --> B["📝 Propose<br/>list what it needs"]
    B --> C["✅ Approve<br/>you decide"]
    C --> D["🔒 Seal<br/>block the rest"]
    D --> E["🧪 Verify<br/>rebuild and test"]
    E --> F["📤 Export<br/>take it anywhere"]
```

Say your app tries to reach `api.stripe.com`. glassbox asks *"Allow?"* You say
yes. After you seal the box, that connection works, and anything you didn't
approve is refused with an event that says so.

Key terms: a **box** is one app in isolation; a **project** is a group of boxes
that belong together; a **grant** is a permission such as "may reach this
website"; **sealing** locks in the approved grants; a **tier** is how strong
the box's walls are.

## Using it

*These commands are the target. `check`, `run`, `ps`, `logs` and `why` exist
today; `grant` and `seal` arrive with phase 3.*

```sh
glassbox check .                              # will this app run here?
glassbox run .                                # run the app in this folder
glassbox ps                                   # list boxes
glassbox logs <box>                           # see its output
glassbox why <box>                            # why did it fail or get blocked?
glassbox grant <box> egress api.stripe.com    # allow one website
glassbox seal <box>                           # lock the permissions
```

The goal: standard Python, Node, Go and Java projects run with **no
configuration**.

### Try it (disposable Linux VM only)

```sh
cargo build --workspace                  # binary: target/debug/glassbox
cd examples/python-invoice-service       # a deliberately messy sample app
../../target/debug/glassbox check .      # will it run here?
../../target/debug/glassbox run .        # run it in a box (needs privileges)
../../target/debug/glassbox ps
```

`examples/` has six sample apps in different languages. `bash examples/run.sh`
runs each one twice, directly and in a box, and compares what it could reach.

## Status

Every phase must pass two gates before it counts as done: an independent review
against the specification, then a **red-team** pass that actively tries to
break out of the box.

| Phase | What arrives | State |
|:---:|---|---|
| 1 | Boxes, logs, events; `check`, `run`, `ps`, `logs`, `why` | **Verified** (review plus four red-team rounds) |
| 2 | Networking between boxes and to the internet | **In review.** Built; under review and red-team |
| 3 | Permissions: observe, approve, seal | Not started |
| 4 | Web interface (a Cockpit plugin) | Early groundwork |
| 5 | Verified recipes and Dockerfile export | Early groundwork |
| 6 | Virtual-machine tier for untrusted code | Not started |
| 7 | Health checks, log viewer, more exporters, secrets | Not started |

Latest full run, inside a disposable VM (December 2026): about 430 unit tests,
and over 2,700 end-to-end checks across 79 of 80 scripts. The one known gap is
an environment issue (a package missing in the test VM), not a failing
feature. The tests include negative security checks that prove a box *cannot*
do something. Passing tests are not a security guarantee.

The benefit over existing tools has **not yet been measured**.

## Limits

- The standard box shares your machine's Linux kernel, so it is **not a strong
  wall against deliberately hostile code**. A stronger tier that runs the app
  in a tiny virtual machine is planned and needs hardware virtualisation.
- Linux only (x86_64 and arm64 planned). Not for Windows.
- Not Kubernetes, not a cloud platform, not a Docker Compose manager.

## How it is built

- **Rust** workspace of 13 crates (`crates/paddock-*`; the command is `glassbox`),
  plus a small JavaScript web interface in `ui/cockpit/`.
- Built on existing primitives: namespaces and cgroups v2 for isolation,
  `nft` (JSON mode) for firewall rules, Caddy for incoming traffic, SQLite for
  the event store.
- A core daemon with no TCP listener, a versioned local API, and a plugin
  socket so other languages can add features.
- Security code fails closed, and every error path produces an event.
- Developed with AI coding agents in separate builder, reviewer and red-team
  roles, under human direction.

| Crate | Role |
|---|---|
| `paddock-core`, `paddock-cli`, `paddock-init` | Supervisor, policy, events, store, the `glassbox` command |
| `paddock-isolation-ns` | Namespace isolation driver (microVM and gVisor drivers are stubs) |
| `paddock-network` | Per-project bridge, DNS, firewall policy, egress and ingress |
| `paddock-spec`, `paddock-spec-export` | Run spec: record, diff, verify, export |
| `paddock-api` | The versioned API |
| `paddock-check`, `paddock-observers`, `paddock-addons` | Compatibility check, observers, add-ons |

## Contributing

See also [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md); license: [MIT](LICENSE).

> [!CAUTION]
> The code creates sandboxes and needs high privileges. Build and test it
> **only in a disposable Linux virtual machine**, never on your own computer.

Inside the VM (needs Rust, `make` and cgroup v2):

```sh
make build    # compile
make test     # unit and integration tests
make e2e      # end-to-end tests; needs the marker file /etc/glassbox-dev-vm
```

On Windows with a WSL2 dev VM named `glassbox-dev`, run from Git Bash:

```sh
sh scripts/vm.sh 'make test'
```

```
crates/        Rust code, one folder per component
ui/cockpit/    web interface
docs/          the specification (DESIGN.md)
tests/e2e/     end-to-end tests
tests/redteam/ attack tests written by the red-team role
examples/      sample apps in six languages
scripts/       developer helpers
```
