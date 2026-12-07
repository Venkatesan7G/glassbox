# Cockpit plugin

Owner: builder-platform. Phase 4, in progress.

> The plugin shows **sample data only**. It is not connected to a glassbox core,
> and it has **not been run inside a real Cockpit or a real browser**.

## Layout

```
glassbox/    the Cockpit package: this folder is what gets installed
test/        tests (Node, no dependencies)
```

No JavaScript dependencies and no build step.

| File | Job |
|---|---|
| `safe-dom.js` | The only way content is built; text from outside can never become markup |
| `text.js` | Plain-language wording and what gets flagged (USE-2, USE-3) |
| `client.js` | The data interface the pages use (**provisional**) |
| `sample-client.js`, `sample-data.js` | Stand-in for the core |
| `views.js` | The pages of DESIGN §11.2 |
| `app.js` | Address handling and error states |
| `main.js` | Browser start-up; the one place that picks the data source |

## Test

Needs Node 18 or newer. Also part of `make test`.

```sh
sh scripts/vm.sh 'node --test ui/cockpit/test/*.test.js'
```

The tests use a small stand-in for the browser document. They do not check
layout, styles, loading in Cockpit or the content security policy.

## Try it in Cockpit (not yet done by anyone)

In a disposable machine that has Cockpit:

```sh
mkdir -p ~/.local/share/cockpit
cp -r ui/cockpit/glassbox ~/.local/share/cockpit/glassbox
```

Then log in to Cockpit and choose "glassbox" in the menu.

## Connecting the real core

Write a client with the methods listed in `glassbox/client.js` that talks to the
core's Unix socket through Cockpit (for example `cockpit.http` with its `unix`
option), and pass it to `createApp` in `main.js`. Rules (SEC-6): no network port,
no login of its own. The protocol and socket path are open; see
`docs/STATUS.md` → "API requests".
