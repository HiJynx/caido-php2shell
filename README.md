# PHP2Shell Finder — a Caido plugin

Finds places where a PHP web app could be escalated from an input to code
execution (the classic "path to shell"), raises a Caido **Finding** for each
candidate, and gives you a **PoC payload generator** to confirm the issue during
an authorized engagement.

> ### ⚠ Authorized use only
> This plugin is for systems you own or are **explicitly contracted to test**
> (pentest engagement, CTF, lab, security research). Dropping a web shell on a
> system without written authorization is illegal in most jurisdictions. The
> generator defaults to a **benign** confirmation payload (echoes a random
> nonce, no OS interaction) — use that to prove execution before anything else,
> keep every request in scope and logged, and remove any uploaded artifact when
> you're done.

## What it detects

Passive analysis of proxied request/response pairs (`packages/backend/src/detector.ts`):

| Category           | Example indicator |
|--------------------|-------------------|
| `lfi`              | `/etc/passwd` content returned, `php://filter` reads, `../` in a PHP param |
| `rfi`              | remote `http(s)://` URL in an include-like parameter |
| `upload`           | multipart upload of `.php/.phtml/.phar/.pht/.inc`, upload forms on PHP apps |
| `deserialization`  | `phar://` wrappers, `unserialize()` warnings |
| `eval-sink`        | `Fatal error` referencing `eval/assert/create_function/preg_replace` |
| `command-sink`     | warnings from `system/exec/shell_exec/passthru/proc_open/popen` |
| `error-disclosure` | PHP errors that leak the sink and file/line |

Each hit becomes a Caido Finding (deduped per path+title) with severity,
confidence, the suspect parameter, evidence, and remediation.

## The payload generator ("PHP2Shell")

`packages/backend/src/payloads.ts` → `generatePayload(opts)` produces the
smallest payload that proves (and optionally leverages) execution through a given
sink. Modes, least→most intrusive:

- **`nonce`** — echoes `M_<nonce>42_<nonce>M`. Pure confirmation, no system calls. **Default; use first.**
- **`sysinfo`** — prints `php_uname()` and uid between the markers.
- **`command`** — password-gated, header-driven single-command runner for authorized post-exploitation.

It also tailors *delivery* to the sink (php://filter source read, log/session
poisoning for LFI, double-extension/polyglot/`.htaccess` tricks for uploads,
phpggc/PHAR notes for deserialization) and returns bypass **variants** plus a
**success signal** the tester can grep responses for to auto-confirm.

The `command` mode payload is gated two ways so a stray file isn't an open
backdoor: it runs nothing unless an `X-P2S: <gate>` header matches, and takes the
command from an `X-P2S-CMD` header rather than the URL.

## Build & install

```bash
npm install
npm run build          # bundles to dist/plugin_package.zip via @caido-community/dev
```

In Caido: **Settings → Plugins → Install package** → pick the built zip.
A **PHP2Shell** item appears in the sidebar with the Findings and Generate panels.

## Layout

```
manifest.json                      plugin manifest (backend + frontend)
packages/backend/src/
  detector.ts                      signature engine (no exploitation)
  payloads.ts                      PoC generator (authorization-gated)
  index.ts                         SDK wiring: scan traffic, raise findings, RPC
packages/frontend/src/
  index.ts                         sidebar page: findings list + generator form
  style.css
```

## Notes on SDK versions

Written against the `@caido/sdk-backend` / `@caido/sdk-frontend` 0.49 shape
(`sdk.findings.create`, `sdk.events.onInterceptResponse`, `sdk.api.register`,
`sdk.navigation.addPage`, `sdk.sidebar.registerItem`). Caido's SDK still moves;
if a call's signature has changed, the two thin adapter functions in
`backend/src/index.ts` (`toRequestView` / `toResponseView`) and the `init`
wiring are the only spots to adjust.
