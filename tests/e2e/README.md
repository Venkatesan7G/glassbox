# End-to-end tests

Shared by both builders. These tests run privileged code, so they run only
inside the disposable dev VM. `make e2e` runs every `tests/e2e/test_*.sh` and
`tests/redteam/test_*.sh` script (the latter owned by red-team alone, and
checked against its approved versions) with bash and refuses to start unless the VM marker
`/etc/glassbox-dev-vm` exists. The runner also compares the machine's security
settings before and after the whole run (SEC-5).

`lib.sh` holds the helpers. Each script uses its own folder under
`/srv/glassbox-e2e/`, its own socket and its own resource group
`/sys/fs/cgroup/glassbox-e2e-<script>`, and removes them afterwards. A check
that cannot run fails; a script that ran no check fails.

The VM needs: `libsqlite3-dev pkg-config python3 python3-flask
python3-requests nodejs golang-go openjdk-17-jdk-headless gcc unzip nftables
util-linux iproute2` and systemd 254 or newer.

| Script | Covers |
|---|---|
| `test_01_box_view.sh` | SEC-1..4, TRN-1/2: what a box cannot see or do, with controls on the machine |
| `test_02_runtimes.sh` | USE-1, compatibility check |
| `test_03_failures.sh` | SEC-8, FAIL-1/2, limits, sensitive folders, USE-3 |
| `test_04_logs.sh` | FST-2, FAIL-3/4, live output, search |
| `test_05_core.sh` | REL-1..3, SEC-6/7, access control, cleanup |
| `test_06_driver.sh` | SEC-8 at each build step (Rust tests marked `ignored`) |
| `test_07_systemd.sh` | REL-1 with the service unit, FST-1, FST-3 |
| `test_30_netns_env.sh` | Phase 2 slice 1a: core, module user and boxes wholly inside a test network namespace (`netns_env.sh`), core options `--plugin-dir`/`--plugin-uid`, shared namespace unchanged (SEC-5, SEC-6, PLG-6) |
| `test_31_plugin_socket.sh` | Phase 2 slice 1b: the network module's socket, peer uid, hidden capabilities in any set, manifests, one module at a time (T8, T35; PLG-2/3/6) |
| `test_32_wiring.sh` | Phase 2 slice 1b: a mentioned box gets eth0, route and resolv.conf before its app; no start when wiring fails (module absent, refusing, slow, wrong config, forwarding off), detach (T7, T32; SEC-8, N2, N3) |
| `test_33_admission.sh` | Phase 2 slice 1b: per-user network projects with quarantine counted, one user's refused file never sent while another's apply is applied, the project file read without following links (T27 core side; H1, H3, H6) |
| `test_34_plugin_health.sh` | Phase 2 slice 2: `plugin.down` once per outage (not connected after start, connection ended, silent, no Pong) in glassbox's history and each wired box owner's only, shown by ps; `plugin.up` with the outage's length; boxes keep their processes; no wired start while down (T10 core side; PLG-4, PLG-5, REL-1, SEC-8, L5) |
| `test_35_detach.sh` | Phase 2 slice 2: boxes stopped while the module is away or found dead at core start are detached with their stored address once it is back; a refused Detach is retried with one warning; a running box is never detached (REL-1..4, FAIL-1, N10) |
| `test_36_egress.sh` | Phase 2 slice 3, real core and module: an egress line nobody approved stays closed (name refused, address unreachable, requires_human event); `approve` by the owner opens it, nobody else's or an agent's; an undeclared name stays blocked; a removed line closes at `apply`, its open connection included; `why` shows who approved; `grant` writes the file as the caller, never through a link, never as root in a user's folder (NET-5, SEC-7, TRN-3; T13, T15, T25, T43, N5, H3) |
| `test_37_terminal.sh` | Phase 2 slice 3: the terminal question (always, once, no), lines an agent user adds asked as new with the file's owner named, an agent-role client never asked; root running a user's folder asked every line every time, the file read as its owner (T30, T31, H3, H4, O10) |
| `test_38_setting_trust.sh` | Phase 2 slice 3: "ask me first" also asks `needs`, only a person sets it; trust per app bound to its folder (path, device, inode), only a person sets it, root not for a user's folder; a trusted app's lines open logged, also one added by someone else; another or a replaced folder is asked; untrust closes its lines at once (owner answer 6) and the next run asks why (T15, T46-T49, O6-O8) |
| `test_39_agents.sh` | Phase 2 slice 3: an agent user's `needs` work, its outside lines wait for root; it cannot approve, set or trust; only root as a person approves an agent; while approved its lines open logged; revoking closes them and their open connection at once (T15, T50, T51-T53, O2, O9, O11) |
| `test_40_network_module.sh` | Phase 2 slice 1b, the thin path with the real core and `glassbox-network`: module and `glassbox-dns` rights, declared connections only, other owners out of reach and unnamed, no address change or spoofing, events per owner, revoked `needs`, name server and module and core restarts, a stopped or removed box leaves nothing (T1, T2, T4-T6, T39; NET-1..4, NET-6, PLG-6, SEC-5, SEC-8, REL-1). The app in the boxes is `netmod_app.py` |
| `test_41_module_protocol.sh` | Phase 2 slice 1b, the module's own checks with a stand-in core (`fake_core.py`): per-project apply, held subnets and addresses, machine namespaces refused (T27, T32 module side), ping during attach, idempotent detach, descriptor counts, never root |
| `test_51_backstop.sh` | Phase 2, the routing backstop into a dummy interface (real module, stand-in core): with `rp_filter` 2 allowed traffic passes and the machine's own packets route; with the module dead and the table gone nothing of a box is forwarded; removed parts are put back; a foreign interface or route cuts every box; with `rp_filter` 1 the backstop is left out, said, and nothing is written (SEC-5, FAIL-2, FAIL-3, T11) |
| `test_50_cut_and_release.sh` | Phase 2, N12 and N13 (core side, stand-in module): `network.cut`/`network.restored` reach the owner with their own kind; a running box reported not connected shows `network: cut` in ps with the module's reason; with a short `--release-hold-seconds`, removed addresses and quarantined subnets go back to the pool only after the hold, only once detached, never while the project file names ingress; a user's quarantined projects stop counting (I6, H6, FAIL-1, FAIL-2) |
| `test_54_revoke_race.sh` | Red-team F2 (stand-in module): rounds of an approved agent's applies racing the administrator's `agent revoke`; afterwards the line is closed in `why` and in the last desired state. Failed on 678c2a2 (9 of 100 rounds), passes after the fix (TRN-3, NET-5, FAIL-2, O9) |
| `test_55_project_folders.sh` | Audit items 1 and 2 (stand-in module): a folder is the project of its name; another folder under that name gets a numbered project and nothing imported, with or without `glassbox.yaml`; only a person's current "yes" moves a name (agent-role, stale and wrong-folder answers refused); apply without a folder and `glassbox.yaml` with a single file refused; revoke closes at once, also typed with the default port, is idempotent, lists approved lines on a typo, is refused for agents and other users, allowed for root and logged in the owner's history; who may read approvals (SEC-7, NET-5, TRN-3, FAIL-2, REL-3) |

The phase 2 module scripts also need the package `conntrack` (conntrack-tools).

`fake_netmod.py` is a test stand-in for the network module (the plugin
protocol of `paddock_api::plugin`, a veth per attach, modes for refusing,
slowness and wrong settings), used until builder-platform's module client
exists.

Phase 2 tests that need a network (core `test_3x`, platform `test_4x`) source
`netns_env.sh` before `lib.sh`: the script runs again inside new network, mount
and pid namespaces with forwarding on there only, a pretend internet beside it,
and afterwards the shared namespace is compared with how it was. It also needs
`iputils-ping`.
