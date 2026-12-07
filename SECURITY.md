# Security policy

glassbox is early-development software and is **not a security guarantee**.
Do not use it to contain code you cannot afford to have escape.

## Report a vulnerability

Please report privately, not in a public issue:

- Use GitHub's **Report a vulnerability** button (Security tab → Advisories).

Include what you ran, the kernel and distro, and how a box escaped or a rule was
bypassed. Escapes from the box, bypasses of the network policy and ways to hide
events are all in scope. Expect a first reply within about a week.

## Safe testing

The code creates namespaces, cgroups and firewall rules and needs high
privileges. Test only in a disposable Linux VM, never on your own machine.
