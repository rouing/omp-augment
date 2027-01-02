# omp-augment

Unified Oh My Pi (`omp`) plugin for Augment Code (`v3.2.0`). It bundles two default-enabled features that share credential resolution in `shared/auth.ts`:

- `provider` (`./provider/index.ts`): direct-HTTP Augment Code chat and streaming model provider (`omp login augment`, dynamic models, `/chat-stream`).
- `cosmos` (`./cosmos/index.ts`): modular Cosmos v3 integration covering Sessions, VFS, Knowledge Base, Experts, Residents, Automation (Workflows, Webhooks, Integrations, Skills, Triggers, Events), Environments, Tunnels, Private Networks, Organization (Spaces, Projects, Groups), native `agent://` subagents, 46 tiered LLM tools, a read-only `cosmos://` internal URL protocol, 11 read-only `cosmos:` deep links, and approval-gated image/file uploads.

Credentials resolve from OMP's encrypted `AuthStorage` (`authStorage.keys.get("augment")`) first, with `AUGMENT_SESSION_AUTH` as a fallback. The plugin never reads `~/.augment/session.json`.

> **Unofficial community plugin:** `omp-augment` is not affiliated with or endorsed by Augment Code. Both `provider` and `cosmos` talk directly to Augment Code's wire endpoints using your own credentials (`omp login augment` or `AUGMENT_SESSION_AUTH`), and upstream API or OMP internal changes (`@oh-my-pi/pi-ai` imports in `provider/index.ts`) may require updates. Tested with Oh My Pi `19.8.14+` on Node.js `24+` (native TypeScript).

## Installation

### Option 1: OMP Marketplace (recommended)

Inside OMP:

```text
/marketplace add rouing/omp-augment
/marketplace install omp-augment@omp-augment
```

Or from the CLI:

```bash
omp plugin marketplace add rouing/omp-augment
omp plugin install --scope user omp-augment@omp-augment
```

### Option 2: Direct Git install

```bash
omp plugin install github:rouing/omp-augment
```

### Option 3: Local development link

```bash
git clone https://github.com/rouing/omp-augment.git
omp plugin link ./omp-augment
```

Restart running OMP sessions after installing or updating so they load the plugin, then sign in with `omp login augment` (or set `AUGMENT_SESSION_AUTH`).

## Features and rollback

Both `provider` and `cosmos` default to `true` in `package.json#omp.features`. Running OMP sessions keep loaded plugins active until restarted.

Disable Cosmos only (keeps the `augment` chat provider active):

```bash
omp plugin features omp-augment --set provider
```

Restore both features:

```bash
omp plugin features omp-augment --set provider,cosmos
```

Avoid `--disable cosmos` when `enabledFeatures` could be `null`; pass `--set provider` explicitly. Check `<cwd>/.omp/plugin-overrides.json` if a project overrides the global selection, then restart OMP and verify from the target workspace.

Disable the entire plugin:

```bash
omp plugin disable omp-augment
```

Uninstall the plugin (removes the symlink, lockfile entry, and plugin settings):

```bash
omp plugin uninstall omp-augment
```

## Settings

Edit settings in OMP via `/settings` -> Plugins -> `omp-augment`, or inspect them with `omp plugin config list omp-augment`.

All 15 keys live in `package.json#omp.settings` and match `COSMOS_SETTINGS_SCHEMA` in `cosmos/settings.ts`. None declare `secret: true`. `loadCosmosSettings()` reads the config on every command or tool invocation, so edits apply immediately without a restart except `hubShortcut`, which is registered at startup and requires restarting OMP (`hubShortcut: ""` disables it). An open `cosmos://` connection keeps its current `requestTimeoutMs` until the session or credentials change, or OMP restarts.

Precedence (highest to lowest):

1. `<cwd>/.omp/plugin-overrides.json`
2. `~/.omp/plugins/omp-plugins.lock.json`
3. Environment variable (`OMP_COSMOS_SPACE_ID` for `defaultSpaceId`)
4. Manifest default

**Global-only enable rule:** the 6 flags in `GLOBAL_ONLY_ENABLE_SETTINGS` (`enableResidentLifecycleTools`, `enableDestructiveSessionTools`, `enableDestructiveAdminTools`, `enableInfraNetworkTools`, `enableLocalFileUploadTool`, and `enableCosmosProtocol`) can be disabled (`false`) in `<cwd>/.omp/plugin-overrides.json`, never enabled (`true`) by a project override. A repository cannot grant itself elevated Cosmos permissions or re-enable `cosmos://` when the global setting is `false`.

| Key                             | Type    | Default         | Range / Step                   | Env var               | Description                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ------------------------------- | ------- | --------------- | ------------------------------ | --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `defaultSpaceId`                | string  | `""`            | any string (`""` = all spaces) | `OMP_COSMOS_SPACE_ID` | Optional default Cosmos Space ID used to filter Experts, Sessions, and Residents. `cosmos://` listings ignore this setting; use `?space=<id>` on sessions, experts, residents, skills, or envs.                                                                                                                                                                                                                                 |
| `defaultListLimit`              | number  | `25`            | `5`-`100` (step `5`)           | -                     | Default number of sessions or messages fetched per list/transcript request. Also caps the page size for `cosmos://sessions` and `cosmos://events`, up to a fixed maximum of 50. `cosmos://` session documents use the server's default message count unless `?limit=` is set.                                                                                                                                                   |
| `pollIntervalSeconds`           | number  | `3`             | `1`-`30` (step `1`)            | -                     | Polling interval in seconds when waiting on a Cosmos cloud agent turn.                                                                                                                                                                                                                                                                                                                                                          |
| `pollTimeoutSeconds`            | number  | `300`           | `15`-`1800` (step `15`)        | -                     | Maximum seconds to wait for a Cosmos cloud agent turn before returning current status.                                                                                                                                                                                                                                                                                                                                          |
| `requestTimeoutMs`              | number  | `30000`         | `5000`-`120000` (step `5000`)  | -                     | Per-request HTTP timeout in milliseconds for Cosmos API calls.                                                                                                                                                                                                                                                                                                                                                                  |
| `defaultWaitForCompletion`      | boolean | `true`          | `true` / `false`               | -                     | Wait and poll until a launched or messaged cloud agent settles instead of returning immediately.                                                                                                                                                                                                                                                                                                                                |
| `enableResidentLifecycleTools`  | boolean | `false`         | `true` / `false`               | -                     | Opt-in (global-only enable): expose approval-gated Resident lifecycle LLM tools (`cosmos_start_resident`, `cosmos_stop_resident`, `cosmos_manage_resident`) and `/cosmos` Resident start/stop actions. Interactive `/cosmos` Resident create, edit, delete, and restore are always available with one-shot approval.                                                                                                            |
| `enableDestructiveSessionTools` | boolean | `false`         | `true` / `false`               | -                     | Opt-in (global-only enable): expose approval-gated `cosmos_delete_session` LLM tool.                                                                                                                                                                                                                                                                                                                                            |
| `enableDestructiveAdminTools`   | boolean | `false`         | `true` / `false`               | -                     | Opt-in (global-only enable): expose approval-gated `cosmos_delete_resource` LLM tool for deletion of VFS files, VFS comments, integration disconnects, Experts, Residents, Event Sources, Workflows, Webhooks, Spaces, Projects, Groups, Base Images, Pools, and Network archiving. Experts and Residents are soft-deleted (restorable) unless `hardDelete: true` is set for a Resident; treat all other types as irreversible. |
| `enableInfraNetworkTools`       | boolean | `false`         | `true` / `false`               | -                     | Opt-in (global-only enable): expose approval-gated infrastructure, tunnel, private network, and local KB sync LLM tools.                                                                                                                                                                                                                                                                                                        |
| `enableLocalFileUploadTool`     | boolean | `false`         | `true` / `false`               | -                     | Opt-in (global-only enable): expose approval-gated CWD-confined local file upload LLM tool (`cosmos_upload_local_file`).                                                                                                                                                                                                                                                                                                        |
| `enableCosmosProtocol`          | boolean | `true`          | `true` / `false`               | -                     | Enable read-only `cosmos://` internal URL handler for main-session read, grep, glob, and completion. Global `false` is final; project overrides may only disable it.                                                                                                                                                                                                                                                            |
| `hubShortcut`                   | string  | `"alt+shift+a"` | key chord or `""`              | -                     | Keyboard shortcut to open the `/cosmos` hub. Empty string disables it; restart OMP to apply changes.                                                                                                                                                                                                                                                                                                                            |
| `showStatusBar`                 | boolean | `true`          | `true` / `false`               | -                     | Show attached Cosmos session and active polling state in the OMP footer status bar.                                                                                                                                                                                                                                                                                                                                             |
| `transcriptMaxCharsPerBlock`    | number  | `4000`          | `500`-`20000` (step `500`)     | -                     | Maximum characters kept per `tool_result`/text block when returning cloud session transcripts to the model.                                                                                                                                                                                                                                                                                                                     |

## `/cosmos` command

Usage:

```text
Usage: /cosmos [spaces | projects | groups | experts [query] | sessions [filter] | residents | skills [query] | triggers | events [source] | workflows | webhooks [set-secret <webhookId> [--from-file <path>]] | integrations | envs | tunnels [agentId] | networks [install-token <tunnelId>] | vfs [scope] | kb [action] | launch | attach <agentId> | subagent <agentId> | send <message> | model [modelId] | rename <newName> | tags [agentId] | mcp-request [agentId] [mcpConfigId] | refresh-git [agentId] | archive [agentId] | unarchive <agentId> | delete <agentId> | pin [agentId] | unpin [agentId] | upload <filePath> | detach | status]
```

Running `/cosmos` with no arguments opens the interactive hub menu, organized into four groups:

- **Sessions & Files:** Cloud Sessions, standalone launch, session filter, Files / VFS, Knowledge Base
- **Experts & Residents:** Browse Experts, Browse Residents
- **Automation:** Cloud Skills, Cloud Triggers, Cloud Events, Cloud Workflows, Cloud Webhooks, Cloud Integrations
- **Infrastructure & Org:** Cloud Environments, Cloud Tunnels, Private Networks, Spaces, Projects, Groups

All 34 subcommands:

- `/cosmos spaces`: browse, create, rename, delete, or select the active Cosmos Space filter.
- `/cosmos projects`: browse, create, manage agents, or delete Cosmos Projects.
- `/cosmos groups`: browse, create, edit, delete, or manage Cosmos Group members.
- `/cosmos experts [query]`: browse, edit (preserving `vm_config.environment_variables`), inspect version history, or launch Cosmos Experts (as attached session or native `agent://` subagent).
- `/cosmos sessions [filter]`: browse, view transcripts and worker sessions, attach, open as subagent, message, rename, archive/unarchive, pin/unpin, delete, or change model on cloud sessions.
- `/cosmos residents`: browse Cosmos Residents and their sessions. In an interactive main TUI session, create, edit, delete (soft or permanent), and restore are always available, each with one-shot approval. Start and stop appear only when `enableResidentLifecycleTools` is `true`.
- `/cosmos skills [query]`: browse, inspect, create, import, or update Cloud Skills.
- `/cosmos triggers`: browse, create, edit (preserving hidden trigger secrets), or delete Cloud Triggers (event sources).
- `/cosmos events [source]`: inspect recent Cloud Events with sanitized, secret-redacted payloads.
- `/cosmos workflows`: browse, create, edit, or delete Cloud Workflows.
- `/cosmos webhooks [set-secret <webhookId> [--from-file <path>]]`: browse webhooks, view setup instructions, or set a webhook secret (TUI-only secret flow).
- `/cosmos integrations`: browse integrations, list Slack channels, or invoke integration actions.
- `/cosmos envs`: browse cloud environments, base images, daemon pools, and async operations.
- `/cosmos tunnels [agentId]`: browse, open, or close cloud tunnels for a session.
- `/cosmos networks [install-token <tunnelId>]`: browse private networks, CAs, routes, and issue install tokens (TUI-only ephemeral display).
- `/cosmos vfs [scope]`: browse, read, version, upload, comment, or delete VFS files.
- `/cosmos kb [action]`: inspect the Knowledge Base manifest, preview a snapshot, or sync locally.
- `/cosmos launch`: launch a standalone Cosmos session on the default Cosmos environment (no custom pool/daemon picker).
- `/cosmos attach <agentId>`: attach the current OMP branch to a cloud session ID (for example `ag-synth-01`) and replay its recent history as a single atomic `cosmos-transcript` message.
- `/cosmos subagent <agentId>`: open an existing Cosmos session as a native OMP `agent://<id>` subagent.
- `/cosmos send <message>`: send a message directly to the attached Cosmos session from an interactive main TUI session without a per-message approval popup. Shares the in-flight turn lock with attached chat input.
- `/cosmos model [modelId]`: switch the attached session's model via `/cloud-agents/agents/update-session-config` and sync attachment state and footer (opens a searchable picker from `/get-models` when `modelId` is omitted).
- `/cosmos rename <newName>`: rename the attached Cosmos session.
- `/cosmos tags [agentId]`: set or delete tags on a Cosmos session (defaults to attached).
- `/cosmos mcp-request [agentId] [mcpConfigId]`: request an MCP server for a Cosmos session.
- `/cosmos refresh-git [agentId]`: refresh `github.com` credentials for a session or daemon VM.
- `/cosmos archive [agentId]`: archive a Cosmos session (defaults to the attached session).
- `/cosmos unarchive <agentId>`: unarchive a Cosmos session by ID.
- `/cosmos delete <agentId>`: permanently delete a Cosmos session after one-shot approval.
- `/cosmos pin [agentId]`: pin a Cosmos session (defaults to the attached session).
- `/cosmos unpin [agentId]`: unpin a Cosmos session (defaults to the attached session).
- `/cosmos upload <filePath>`: upload a local file as a `secret-url` artifact link after one-shot approval (and send the markdown link if a session is attached).
- `/cosmos detach`: detach the branch, cancel active polling, and return plain prompts to the local model.
- `/cosmos status`: show attachment state, active Space filter, auth readiness, and effective settings with their sources.

Unrecognized subcommands and most invalid arguments print the usage line above; invalid `vfs` and `kb` arguments print their own usage line.

### Standalone launch vs. Expert custom routing

`/cosmos launch` and `cosmos_create_session` always launch on the default Cosmos environment. Custom execution-target routing (`pickExecutionTarget`) is available only when launching an Expert (for example `exp-synth-01`): pools and daemons are selectable overrides, while base images are displayed as informational only and cannot be selected as routing targets.

## Native `agent://` subagents

Cosmos sessions can run as native OMP `agent://<id>` subagents via `ctx.startAgent`:

- Start from `/cosmos subagent <agentId>`, from Expert/session detail actions, or via `cosmos_run_expert(asSubagent: true)` (cannot be combined with `attach: true` or explicit `wait: true`).
- **Operator vs. peer message gate:** messages tagged `operator: true` deliver directly to the remote session. Non-operator (peer) messages require a one-shot `ctx.ui.approve` prompt showing the target and exact message text before sending. Note that collab-chat participants count as operators because OMP assigns both the same sender ID.
- **Job-cap fallback:** if `ctx.startAgent` fails (for example due to an OMP subagent job cap), `cosmos_run_expert(asSubagent: true)` returns the already-created session's ID with `subagentFallback: true` and does not wait, poll, or attach; follow up with `cosmos_get_session` or `/cosmos attach <agentId>`. The TUI **Launch as OMP subagent** action attaches the session to the current branch instead. Neither path creates a duplicate remote agent.

## Attached-mode UX

- **Live chat routing and concurrency (`AttachedTurnLock`):** while attached in an interactive main TUI session, plain prompts route to the attached Cosmos session; slash commands pass through locally. Messages (`cosmos-user`, `cosmos-reply`, `cosmos-notice`, `cosmos-transcript`) use `display: true, excludeFromContext: true, triggerTurn: false` so remote content stays out of local LLM context. A runtime-owned `AttachedTurnLock` (`cosmos/turn-lock.ts`) coordinates exclusive single-flight turns across attached TUI prompts, file/image uploads, and attached LLM tools (`cosmos_send_message` with a synchronous `beforeSend` pre-send check, plus `cosmos_run_expert` and `cosmos_create_session` during attach-then-poll). While a turn is in flight, a new prompt's text is restored to the editor with a notice (re-attach any images before resending; image-only prompts are not restored). If the host UI has no editor support, one follow-up (including images) queues in a 1-slot buffer and replays on release; further prompts are not sent and show a warning. Detaching or switching sessions synchronously aborts the active lease and clears the queue.
- **Composer cue:** registers the `cosmos-attached` composer shape, falling back to `ctx.ui.setWidget("cosmos-attached", ...)` when composer shapes are unavailable.
- **Status bar:** updates the `cosmos` footer status (`Cosmos: <expert> · <model> · <status>`) when `showStatusBar` is `true` and syncs the OMP session name to the attached Cosmos session name.
- **Read-only `cosmos:` deep links:** all 11 link inspectors route through `runLinkInspection` (`cosmos/ui-core.ts`) via `link_activate`, with exhaustive read-only dispatch, untrusted framing, and control-character sanitization (see [Structured redaction threat model](#structured-redaction-threat-model) for per-inspector redaction boundaries):
  - `cosmos:session/<id>`
  - `cosmos:expert/<id>`
  - `cosmos:skill/<id>`
  - `cosmos:trigger/<id>`
  - `cosmos:workflow/<id>`
  - `cosmos:webhook/<id>`
  - `cosmos:project/<id>`
  - `cosmos:group/<id>`
  - `cosmos:network/<id>`
  - `cosmos:env/<id>`
  - `cosmos:vfs/<scope>/<spaceId-or-->/<encoded-path>` (`<scope>` is `user`, `org`, or `space`; `space` requires a non-`-` space ID while `user`/`org` require `-`; `<encoded-path>` is single percent-decoded and rejected if it contains traversal segments, leading `/`, backslashes, Windows drive prefixes, disallowed control/format characters, or exceeds `MAX_VFS_PATH_CHARS`)

  `extensionRenderers.assistantText` is off by default in OMP and must be enabled in OMP settings for clickable links inside assistant prose.

- **Hub shortcut:** defaults to `alt+shift+a` (`hubShortcut`). On `session_start` in an interactive TUI main session, the plugin warns if the chord conflicts with a reserved shortcut, OMP keybinding, or another extension. Changing `hubShortcut` requires restarting OMP.

## Read-only `cosmos://` internal URL protocol

The `cosmos://` handler (`cosmos/protocol.ts`, `cosmos/protocol-uri.ts`, `cosmos/protocol-render.ts`, `cosmos/protocol-owner.ts`, `cosmos/protocol-router-adapter.ts`) exposes read-only access to Cosmos resources through OMP's internal URL router (`read`, `grep`, `glob`, completion, and embedded-shell `bash`, not interactive PTY `bash`). Composer completion suggests only static collection prefixes. It makes no network requests and never lists remote IDs.

### Address forms

There are 16 top-level collections covering all 17 read domains (`sessions/<id>/tunnels` covers tunnels). `events`, `integrations`, and `spaces` are index documents, not directories.

| Form                     | Example                                                                                                                                                                                                                                                                                                              | Notes                                                                                                                                                                                                                            |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Root                     | `cosmos://`                                                                                                                                                                                                                                                                                                          | Static listing of collections (no credentials or network call).                                                                                                                                                                  |
| Collections (dirs)       | `cosmos://sessions/`, `cosmos://experts/`, `cosmos://residents/`, `cosmos://skills/`, `cosmos://triggers/`, `cosmos://workflows/`, `cosmos://webhooks/`, `cosmos://envs/`, `cosmos://networks/`, `cosmos://projects/`, `cosmos://groups/`                                                                            | Query filters where supported (`space`, `limit`, `includeArchived`, `pageToken`).                                                                                                                                                |
| Index documents          | `cosmos://events?source=<id>&limit=10`, `cosmos://integrations`, `cosmos://spaces`                                                                                                                                                                                                                                   | Rendered as single documents; no child segments allowed.                                                                                                                                                                         |
| Item & sub-resource docs | `cosmos://sessions/<id>/transcript`, `cosmos://sessions/<id>/workers`, `cosmos://sessions/<id>/tunnels`, `cosmos://experts/<id>/versions/2`, `cosmos://residents/<id>/sessions`, `cosmos://envs/<id>/{builds,versions,daemons}`, `cosmos://networks/<id>/{routes,replicas,activity}`, `cosmos://groups/<id>/members` | Explicit sub-resources are not returned by `readDirectory`.                                                                                                                                                                      |
| VFS                      | `cosmos://vfs/user/`, `cosmos://vfs/org/`, `cosmos://vfs/space/<spaceId>/path/to/file`, `cosmos://vfs/file/<fileId>/{comments,versions}`                                                                                                                                                                             | Scope paths accept `?version=...` with optional `&seq=...`, or `?comments=true` with optional `&pageToken=...`. `vfs/file/<fileId>/comments` and `/versions` accept only `?pageToken=...`; `vfs/file/<fileId>` accepts no query. |
| Knowledge Base           | `cosmos://kb/`, `cosmos://kb/path/to/entry`                                                                                                                                                                                                                                                                          | Metadata only. Document bodies are never returned over `cosmos://`.                                                                                                                                                              |

Percent-encode colons as `%3A` in query and path values, and place line selectors after the query string (for example `cosmos://vfs/user/notes/plan.md?version=2026-12-31T12%3A30%3A00Z:1-20`). Fragments (`#`) and backslashes (`\`) are rejected.

### Behavior, access control, and limits

- **Read-only:** `write`, `edit`, `locate`, `locateSync`, and `enumerate` are intentionally omitted, and `COSMOS_PROTOCOL_SPEC` sets `immutable: true`, so OMP's router denies every write.
- **Who can use it (8-step fail-closed gate):** only an active main-depth (`taskDepth === 0`) session registered as `kind === "main"` in `AgentRegistry` with a matching session manager, agent ID, owned `cosmos_list_sessions` tool definition, active owner lease, and `enableCosmosProtocol: true`. Advisors, `/btw` side questions, `/tan` forks (`tanFork`), worker sessions (`workPoolWorker`), subagents, sessions where this plugin is suspended, disposed sessions, and missing or mismatched identities are refused with `EACCES`.
- **Paging:** `cosmos://sessions`, `cosmos://experts`, and `cosmos://events` return one page. For sessions and events, the page size is the smallest of `?limit=`, `defaultListLimit`, and 50. Experts pages are sized by the server and accept no `limit`. Session and transcript documents show a notice when messages are omitted. `cosmos://groups`, `cosmos://sessions/<id>/workers`, and `cosmos://groups/<id>/members` use bounded auto-paging with a truncation notice when incomplete. `cosmos://networks/<id>/activity` shows only the first page: it may display a next-page cursor, but the URI accepts no `pageToken`.
- **Untrusted framing on excerpts:** all remote content is untrusted data and secret-scrubbed on all 17 domains. Excerpts or line selectors may omit the outer untrusted-data frame.
- **Rate and concurrency limits:** each owner enforces 200 HTTP attempts per rolling 60-second window and 4 concurrent in-flight attempts (`MAX_PROTOCOL_HTTP_REQUESTS_PER_WINDOW`, `MAX_PROTOCOL_CONCURRENCY`).
- **Router degradation and reloads:** `cosmos/protocol-router-adapter.ts` degrades cleanly without throwing if OMP's `internal-urls` subpath is missing or incompatible, if `cosmos` is built in, or if a foreign handler already owns `cosmos`. Multiple `?mtime=` reloads share one branded handler (`Symbol.for("omp-augment.cosmos-protocol/v1")`).
- **Difference from clickable `cosmos:` links:** clickable `cosmos:` links, and `cosmos://` links to the same 11 resource kinds, route through `link_activate` and `runLinkInspection`. A clickable `cosmos://` link must have no query, and VFS files must use a scope path. Resident, Knowledge Base, `vfs/file/<fileId>`, and sub-resource URLs such as `/transcript` have no inspector. Clickable links are not gated by `enableCosmosProtocol`, and require `extensionRenderers.assistantText: true` in OMP settings to be clickable inside assistant prose.

## Image, file, and LLM local file uploads

Attached chat images (in attached mode) and `/cosmos upload <filePath>` upload bytes to signed URLs as `secret-url` (visibility `1`) hosted artifacts and produce markdown links. The opt-in `cosmos_upload_local_file` LLM tool (gated by `enableLocalFileUploadTool`) requires a `target`: `hosted_artifact` creates a `secret-url` artifact and returns its metadata; `vfs` writes to a VFS path and returns VFS file metadata, with no `secret-url` link.

- **Approval disclosure:** every hosted-artifact upload batch requires a one-shot `ctx.ui.approve` prompt that explicitly states: `"Anyone with the link may be able to open these files. Tenant-only links are not supported."` For `target: "vfs"`, the one-shot prompt shows the scope, VFS path, and base sequence instead.
- **Upstream limitations:** `tenant` artifact visibility is blocked upstream, so only `secret-url` links are supported. Whether the remote cloud agent views linked images as multimodal model input is unverified; UI notices label them `"image link(s)"` rather than claiming inline vision ingestion.
- **CWD confinement and file safety:** local file reads open with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` and enforce a 25 MiB cap (`MAX_UPLOAD_FILE_BYTES`); VFS uploads are limited to 10 MiB (`MAX_VFS_BINARY_READ_BYTES`). Attached chat images are capped at 5 images per turn x 10 MiB each (`MAX_IMAGES_PER_TURN`, `MAX_IMAGE_BYTES`). `cosmos_upload_local_file` additionally resolves `realpath` to confine paths inside `cwd` and rejects hard links (`nlink > 1`).
- **Secret denylist for LLM uploads (`LLM_UPLOAD_SECRET_DENYLIST_NOTE`):** blocks credential and secret files and directories using an expanded `cwd`-relative denylist plus absolute secret-directory protection (such as `.ssh` and `.aws`), including `.git`, `.ssh`, `.aws`, `.gnupg`, `.omp`, `.augment`, `.kube`, `.docker`, `.config/gh`, `.azure/accessTokens.json`, `.env*`, `*.env`, `*.key`, `*.pem`, rotated `*.key.*`/`*.pem.*` backups, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.ppk`, `*.tfstate`, `*.tfvars`, `*.kdbx`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `id_dsa*`, `secrets.ya?ml`, `service-account*.json`, `token.json`, `.vault-token`, `kubeconfig`, `.htpasswd`, `auth.json`, `agent-secrets.json`, `mcp.json`, `agent.db*`, `config.json`, `keystore.properties`, `google-services.json`, `play-publisher.json`, `credentials*`, `.netrc`, `.npmrc`, `.git-credentials`, `.pgpass`, `.pypirc`, and `*.bak`/`*.old`/`*.orig`/`*.backup` copies of blocked secret filenames.
- **SSRF protection:** signed upload PUTs use `node:https` with DNS-pinned lookup and separate IPv4/IPv6 `net.BlockList` checks blocking loopback, private, link-local, multicast, and non-global addresses.
- **Cleanup semantics:** if an upload batch fails before sending, the plugin attempts best-effort cleanup of artifacts created during that batch (warning that links may still be live if cleanup fails). Once a message containing artifact links has been sent, those artifacts are not deleted automatically.

## LLM tools

All 46 tools register with `defaultInactive: true`. The 23 read-only tools use `approval: "read"` and `loadMode: "discoverable"`; the 23 mutating tools use `approval: "exec"` and `loadMode: "essential"`.

Approximate test-harness JSON Schema footprint (not OMP wire sizes): the 36 default-active interactive TUI tools measure roughly 36,830 bytes, and all 46 tools measure roughly 56,467 bytes.

### Read-only tools (23, `discoverable`)

| Tool                            | Access | Tier / Opt-in gate | Notes                                                                   |
| ------------------------------- | ------ | ------------------ | ----------------------------------------------------------------------- |
| `cosmos_list_spaces`            | read   | `read`             | List accessible Cosmos Spaces.                                          |
| `cosmos_list_experts`           | read   | `read`             | List Experts (filtered by optional Space/query).                        |
| `cosmos_get_expert`             | read   | `read`             | Read Expert configuration (env-var names only; secret values stripped). |
| `cosmos_list_expert_versions`   | read   | `read`             | Read Expert version snapshots (secret env values never shown).          |
| `cosmos_list_sessions`          | read   | `read`             | List cloud sessions.                                                    |
| `cosmos_get_session`            | read   | `read`             | Read session metadata and sanitized transcript.                         |
| `cosmos_list_residents`         | read   | `read`             | List Residents and their sessions.                                      |
| `cosmos_list_resident_versions` | read   | `read`             | Read Resident version snapshots (secret values stripped).               |
| `cosmos_list_environments`      | read   | `read`             | List available pools, daemons, and base images (informational).         |
| `cosmos_inspect_environment`    | read   | `read`             | Inspect environment, base image, pool, or async operation details.      |
| `cosmos_list_skills`            | read   | `read`             | List Cloud Skills.                                                      |
| `cosmos_get_skill`              | read   | `read`             | Inspect a single Cloud Skill.                                           |
| `cosmos_list_triggers`          | read   | `read`             | List event source triggers or inspect one by ID (secrets redacted).     |
| `cosmos_list_events`            | read   | `read`             | List recent Cloud Events with secret-redacted payloads.                 |
| `cosmos_list_workflows`         | read   | `read`             | List or inspect Cloud Workflows.                                        |
| `cosmos_list_webhooks`          | read   | `read`             | List or inspect webhooks (secrets scrubbed whole-field).                |
| `cosmos_list_integrations`      | read   | `read`             | List integrations and inspect available channels/actions.               |
| `cosmos_list_tunnels`           | read   | `read`             | List cloud tunnels for a session.                                       |
| `cosmos_inspect_network`        | read   | `read`             | Inspect private networks, CAs, routes, and tunnel posture.              |
| `cosmos_list_projects`          | read   | `read`             | List or inspect Cosmos Projects.                                        |
| `cosmos_list_groups`            | read   | `read`             | List or inspect Cosmos Groups and members.                              |
| `cosmos_vfs_read`               | read   | `read`             | Browse, read, or inspect versions/comments of VFS files.                |
| `cosmos_kb_inspect`             | read   | `read`             | Inspect Knowledge Base manifest and snapshot previews.                  |

### Mutating tools (23, `essential`)

| Tool                        | Access   | Tier / Opt-in gate                                      | Notes                                                                                                                                                                                                                                                                                                                           |
| --------------------------- | -------- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cosmos_run_expert`         | mutating | `standard_mutating`                                     | Launch an Expert (`create-agent`); supports `asSubagent: true`.                                                                                                                                                                                                                                                                 |
| `cosmos_send_message`       | mutating | `standard_mutating`                                     | Send a message to a cloud session.                                                                                                                                                                                                                                                                                              |
| `cosmos_create_session`     | mutating | `standard_mutating`                                     | Create a standalone session on the default Cosmos environment.                                                                                                                                                                                                                                                                  |
| `cosmos_rename_session`     | mutating | `standard_mutating`                                     | Rename a cloud session.                                                                                                                                                                                                                                                                                                         |
| `cosmos_archive_session`    | mutating | `standard_mutating`                                     | Archive or unarchive a cloud session.                                                                                                                                                                                                                                                                                           |
| `cosmos_session_ops`        | mutating | `standard_mutating`                                     | Pin/unpin, change model, set/delete tags, request MCP servers, or refresh git credentials.                                                                                                                                                                                                                                      |
| `cosmos_vfs_write`          | mutating | `standard_mutating`                                     | Write text to VFS files, ensure a stable file identity, or add comment events (no deletion).                                                                                                                                                                                                                                    |
| `cosmos_manage_expert`      | mutating | `standard_mutating`                                     | Create, edit, or restore Experts (preserves hidden env vars; no secret value upserts).                                                                                                                                                                                                                                          |
| `cosmos_manage_skills`      | mutating | `standard_mutating`                                     | Create, import, or propose updates to Cloud Skills.                                                                                                                                                                                                                                                                             |
| `cosmos_manage_triggers`    | mutating | `standard_mutating`                                     | Create or update Cloud Triggers (preserves hidden trigger secrets) and Cloud Workflows.                                                                                                                                                                                                                                         |
| `cosmos_manage_webhook`     | mutating | `standard_mutating`                                     | Create or update webhook metadata (never accepts `set_secret`).                                                                                                                                                                                                                                                                 |
| `cosmos_invoke_integration` | mutating | `standard_mutating`                                     | Invoke an approved Cloud Integration action.                                                                                                                                                                                                                                                                                    |
| `cosmos_manage_org`         | mutating | `standard_mutating`                                     | Create or update Spaces and Groups, create Projects, and add/remove Project agents and Group members (no resource deletion).                                                                                                                                                                                                    |
| `cosmos_start_resident`     | mutating | `resident_lifecycle` (`enableResidentLifecycleTools`)   | Start a Resident.                                                                                                                                                                                                                                                                                                               |
| `cosmos_stop_resident`      | mutating | `resident_lifecycle` (`enableResidentLifecycleTools`)   | Stop a Resident.                                                                                                                                                                                                                                                                                                                |
| `cosmos_manage_resident`    | mutating | `resident_lifecycle` (`enableResidentLifecycleTools`)   | Create, update, or restore a Resident (deletion is in `cosmos_delete_resource`).                                                                                                                                                                                                                                                |
| `cosmos_delete_session`     | mutating | `destructive_session` (`enableDestructiveSessionTools`) | Permanently delete a cloud session.                                                                                                                                                                                                                                                                                             |
| `cosmos_delete_resource`    | mutating | `destructive_admin` (`enableDestructiveAdminTools`)     | Delete VFS files/comments, Experts, Residents, Event Sources, Workflows, Webhooks, Spaces, Projects, Groups, Base Images, or Pools; disconnect integrations; or archive Networks. Experts and Residents are soft-deleted (restorable); `hardDelete: true` (Residents only) is permanent. Treat all other types as irreversible. |
| `cosmos_sync_kb`            | mutating | `infra_network` (`enableInfraNetworkTools`)             | Sync Knowledge Base snapshots locally.                                                                                                                                                                                                                                                                                          |
| `cosmos_manage_environment` | mutating | `infra_network` (`enableInfraNetworkTools`)             | Create, update, duplicate, restore, rebuild, or refresh base images; update snapshots; reconcile repositories; cancel operations; create or update daemon pools.                                                                                                                                                                |
| `cosmos_manage_tunnel`      | mutating | `infra_network` (`enableInfraNetworkTools`)             | Open or close cloud tunnels.                                                                                                                                                                                                                                                                                                    |
| `cosmos_manage_network`     | mutating | `infra_network` (`enableInfraNetworkTools`)             | Create or update private networks; set source CIDRs; register, approve, or revoke CAs; revoke server certificates and install tokens; create or delete federation rules; grant routes and set default grants (never issues `install_token`).                                                                                    |
| `cosmos_upload_local_file`  | mutating | `local_file_upload` (`enableLocalFileUploadTool`)       | Upload a CWD-confined, denylist-checked local file as a `secret-url` hosted artifact (25 MiB max) or to a VFS path (10 MiB max).                                                                                                                                                                                                |

## Security and trust boundaries

- **3-layer main-session and TUI gating:** Layer 1 keeps all tools `defaultInactive: true` and syncs read-only tools only when `agent.kind === "main"`, and mutating tools only when `agent.kind === "main" && hasUI === true && mode === "tui"`. Layer 2 enforces the same check in the `tool_call` hook (plus opt-in flags). Layer 3 repeats the check fail-closed inside every tool's `execute()`. RPC, ACP (`mode === "rpc"` even with `hasUI === true`), headless, print, subagent, and advisor sessions fail closed for mutations.
- **One-shot approval with no fallback:** mutating LLM tools, uploads, peer-originated subagent messages, and gated TUI actions require a non-cacheable `ctx.ui.approve` prompt returning `"once"`. There is no `confirm()` fallback. Interactive `/cosmos experts` launches proceed after the user views the bordered detail card and clicks **Launch Expert**; `/cosmos launch`, `rename`, `model`, `archive`/`unarchive`, and `pin`/`unpin`, as well as plain chat follow-ups in an already-attached interactive main TUI session or `/cosmos send <message>`, run directly from the interactive main TUI without an approval prompt.
- **Approval payload integrity (`v3.1.0`):** all caller-supplied `kind: "payload"` fields combined, including VFS content/comments, environment scripts, skill files, change notes, workflow/expert instructions, descriptions, initial messages, and tunnel close reasons, render in full up to a 32,000-character aggregate reviewable limit per prompt. If a prompt exceeds that limit, it fails closed before approval with zero writes. Existing remote `"Current ..."` and delete-target descriptions are exempt and clipped with a truncation notice so oversized records can still be shortened or deleted.
- **KB sync safety (`cosmos/kb-sync.ts`):** async local Knowledge Base sync rejects KB-only dot-paths (such as `.gitkeep`, `.git/config`, and `.envrc`), rejects live remote paths with invisible, bidi, or variation-selector characters (`SINGLE_LINE_DISALLOWED_RE`), and enforces case-fold collision guards so distinct remote paths cannot collide on case-insensitive filesystems. Deleted tombstones are skipped cleanly, and ordinary VFS dotfiles (such as `.github/...`) stay supported in VFS read/write. Every sync binds approval to a SHA-256 `approvalDigest` checked both before and after staging to stop TOCTOU drift, uses host-bound lock claims (`os.hostname()`, PID, and nonce) with recursive dead-lock recovery, validates `.kb-state` against `schemaVersion: 1`, and promotes the staged directory by rename after identity checks (moving any existing target to a backup first and attempting rollback if promotion fails).
- **TUI-only secret boundaries:** `webhooks set-secret`, `networks install-token`, and Expert/Base Image environment-variable value upserts are restricted to interactive TUI flows. LLM tools never accept or return raw env-var secret values, `set_secret`, or `install_token`. One-time secrets are shown via `showEphemeralSecretOnce` and are never written to OMP session JSONL.
- **Raw read-modify-write preservation:** `patchExpert` preserves hidden fields including `vm_config.environment_variables` (only env-var names appear in parsed views). `patchEventSource` preserves hidden trigger secrets and rejects redaction-marker placeholders so callers cannot overwrite real secrets with masked strings.
- **Error-body suppression:** HTTP error response bodies are suppressed (`SUPPRESS_ERROR_BODY_PREFIXES` in `cosmos/client-core.ts`) for `/cloud-spaces/`, `/cloud-projects/`, `/cloud-groups/`, `/cloud-residents/`, `/cloud-agents/artifacts/`, `/cloud-experts/experts/`, `/cloud-triggers/event-sources/`, `/cloud-events/`, `/cloud-webhooks/`, `/cloud-networks/`, `/cloud-environments/base-images/`, `/cloud-environments/environments/`, `/cloud-environments/pools/`, `/cloud-environments/operations/`, `/cloud-tunnels/`, `/cloud-integrations/`, `/cloud-triggers/workflows/`, `/cloud-agents/vfs/`, `/cloud-agents/kb/`, `/cloud-agents/skills/`, `/cloud-agents/agents/refresh-git-credentials`, `/cloud-agents/agents/request-mcp-server`, and `/settings/`.
- **Untrusted framing and `BudgetedReadPayload`:** read-tool handlers return the compile-time branded `BudgetedReadPayload<T>` type (`untrusted: true` plus a unique symbol brand in `cosmos/tools-shared.ts`), enforcing untrusted framing, control-character stripping, marker neutralization, and size budgeting across cloud transcripts, spaces, sessions, environments/daemons, VFS listings and content, KB manifests and previews, event payloads, and org records. Separately, `cosmos/subagent.ts` neutralizes and budgets subagent blocks, fallbacks, and decoded tool arguments. Redacted metadata fields such as `vmErrorMessage` are also scrubbed. `transcriptMaxCharsPerBlock` caps transcript blocks and event payloads; VFS file, version, and comment text and KB previews use a fixed 32,000-character cap (`MAX_VFS_LLM_READ_CHARS`).
- **Module and dependency boundaries:** zero runtime npm dependencies, inside `cosmos/`, only erased `import type` references to `@oh-my-pi/*` except the single dynamic `import("@oh-my-pi/pi-coding-agent/internal-urls")` in `cosmos/protocol-router-adapter.ts` (`provider/index.ts` imports `@oh-my-pi/pi-ai` at runtime), and an acyclic modular `cosmos/` layout rooted at the pure zero-import leaf `cosmos/redaction.ts` (re-exported via `cosmos/client-core.ts`), running on Node.js 24+ (native TypeScript). Non-idempotent mutations perform zero automatic retries.

### Structured redaction threat model

The plugin separates four distinct safety layers:

- **Display sanitizing (`sanitizeForDisplay`, `stripControlChars`):** strips ANSI escape sequences and non-printable control characters. `sanitizeForDisplay` also strips Unicode format/default-ignorable characters, line separators, and unpaired UTF-16 surrogate units (`0xD800`..`0xDFFF`) so split invisible tags cannot coalesce into valid tag characters, while preserving valid supplementary pairs such as emoji.
- **Untrusted-marker neutralizing (`neutralizeUntrustedMarkers`):** runs `sanitizeForDisplay` and neutralizes embedded framing markers so remote text cannot spoof boundary tags.
- **Structured scrubbing (`cosmos/redaction.ts` via `scrubSecretStrings`, `redactCosmosSecretObject`):** scrubs recognized secret keys, containers, headers, PEM blocks, Bearer tokens, and JWTs.
- **Known-secret replacement:** `sanitizeErrorSnippet` replaces the active `accessToken` literally before and after normalization. Webhook setup collects known secrets (`collectKnownSecrets`), replaces any field containing a literal, percent-encoded, or `+`-encoded match whole-field with `[REDACTED]` (`scrubPrepared`), and fails closed when item or distinct-secret caps are exceeded; `scrubKnownSecret` applies the same whole-field check to the URL returned after webhook creation.

**Redacted surfaces:**

- HTTP error snippets (`sanitizeErrorSnippet`, capped at `MAX_ERROR_SNIPPET_CHARS` = 300). Secret-bearing endpoints also suppress error bodies via `SUPPRESS_ERROR_BODY_PREFIXES`.
- Event payloads and trigger configs (redacted by secret key name and structured patterns).
- Webhook secrets (whole-field / allowlisted parser that preserves `webhookId` without running `redactCosmosSecretObject` on the webhook record itself).
- Workflow `eventFilter` values, trigger detail configs, and integration details.
- Private-network error reasons, audit entries, mutation acknowledgements, and private PEM keys and private JWK parameters in network CA/JWKS inputs; environment error messages (including `vmErrorMessage`), build errors, and update scripts.
- Base-image `tags` in the `cosmos:env` link inspector and in `cosmos://envs/<id>` and `cosmos://envs/<id>/versions` documents. LLM `summarizeBaseImage` output and the interactive `/cosmos envs` detail card (`runBaseImageDetailFlow`) do not redact `tags`.
- `cosmos://` internal URL responses are secret-scrubbed across all 17 read domains (stricter than `cosmos_vfs_read`, `cosmos_get_session`, skill files, comments, and KB previews, which remain unscrubbed as documented below).
- All 11 `cosmos:` link inspectors route through `runLinkInspection`: `expert`, `workflow`, `webhook`, `project`, `group`, `network`, `env`, and `vfs` scrub recognized secret patterns, `trigger` redacts its `Config (redacted):` block via `redactCosmosSecretObject`, and `session` / `skill` scrub metadata and titles.

**Surfaces without secret scrubbing:**

- `cosmos_get_session` transcripts, `/cosmos sessions` transcript view, Skill files, `/cosmos vfs` interactive reader, and VFS file/version text, VFS comments, and KB snapshot previews returned by `cosmos_vfs_read` / `cosmos_kb_inspect` are untrusted-framed and control-char sanitized without secret scrubbing so code and documentation are not silently altered. Spaces, sessions, environments/daemons, VFS listings, and KB manifests are framed as untrusted, neutralized, and size-budgeted through `BudgetedReadPayload`, while `cosmos/subagent.ts` neutralizes and budgets subagent blocks, fallbacks, and decoded tool arguments; redacted metadata such as `vmErrorMessage` is scrubbed. Any unredacted surface can still expose secrets to the model.
- Remote free text is unscrubbed unless listed as redacted above (including workflow `description` and `initialInstructions`, and Expert `systemPrompt`).
- In the `session` and `skill` link inspectors, metadata and titles are scrubbed while transcript and skill-file bodies stay unscrubbed (untrusted-framed and control-sanitized).

**What structured redaction guarantees:**

- Linear-time (`O(N)`) pipeline in `cosmos/redaction.ts` (zero runtime imports, re-exported via `cosmos/client-core.ts`). It normalizes terminal escapes, control chars, invisible/format chars (`\p{Cf}`, default-ignorable, `U+2028`/`U+2029`), and lone UTF-16 surrogates, using a `\0` boundary placeholder and a second pass so removed chars cannot glue tokens together. It then scrubs all PEM blocks (including public certificates, complete or unclosed), URL userinfo before `@` (exempting `git@`, and hiding unclosed authorities when `truncatedTail: true`), standalone JWTs (including non-`eyJ` second segments and EOF-clipped tails when `truncatedTail: true`), known key formats (including after `\n`, `\r`, `\t`, `\u000a`, or `%0a`), labelled values, and `Bearer` values (keeping key names visible, e.g. `api_key=[REDACTED_SECRET]`).
- **Six rules for labelled values:**
  1. **Clean quote or bracket pair:** hide only that value when it is followed by `,`, `;`, `)`, `}`, `]`, or end of text. Works at any JSON escape depth.
  2. **Anything else:** hide the whole line, plus every deeper-indented line below it. If that line opens another quote or bracket, hide until it closes.
  3. **Unquoted headers:** always hide the whole line (including prefixed headers such as `X-Forwarded-Authorization` and `HTTP_AUTHORIZATION=`).
  4. **Markers never end a value:** markers emitted during the run are held as internal placeholders. A marker already in the text is left alone only when it is the complete value.
  5. **`name`/`value` pairs:** if the text names a secret anywhere, hide every `value` field (and all quoted `value` fields when `truncatedTail: true`).
  6. **Plain-text keys must end in a secret word:** ordinary paths, code, counts, and types (`tokenCount = ...`, `tokens_used=87`, `password: string`) stay visible.
- **Known key formats scrubbed:** GitHub classic/OAuth/App/refresh (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`) and fine-grained PAT (`github_pat_`), GitLab PAT/runner/deploy/feed/feature/SCIM/OAuth/agent/mail/CI/legacy (`glpat-`, `glrt-`, `gldt-`, etc., `GR1348941`), OpenAI (`sk-proj-`/`sk-svcacct-`/`sk-admin-` and legacy `T3BlbkFJ`), Anthropic (`sk-ant-api03-`/`admin01-`/`oat01-`), AWS access key IDs (`AKIA`/`ASIA`/`ABIA`/`ACCA`/`A3T*`), Google API keys (`AIza`) and OAuth secrets (`GOCSPX-`), Slack (`xox*`, `xoxe.xox[bp]-`, `xapp-`), Stripe (`sk_`/`rk_` with `live`/`test`/`prod`), npm (`npm_`), PyPI (`pypi-AgEIcHlwaS5vcmc`), HuggingFace (`hf_`), SendGrid (`SG.`), Supabase (`sbp_`), DigitalOcean (`do[opr]_v1_`), Age private keys (`AGE-SECRET-KEY-1`), DoorKing (`dks_`/`dkm_`/`dkg_`/`dkr_`), and standalone JWTs (`eyJ...`). Benign IDs (`sk-1`, `sk-new`, `sk-existing-99`, `cosmos://skills/<id>`, UUIDs, git SHAs, `toolu_`/`call_`) pass through untouched.
- **Idempotency:** emitted markers (`[REDACTED]`, `[REDACTED_SECRET]`, `[REDACTED_HEADER]`, `[REDACTED_JWT]`) do not re-trigger redaction rules (`scrubSecretStrings(scrubSecretStrings(x)) === scrubSecretStrings(x)`).

**Explicit non-goals, known gaps, and accepted over-redaction:**

- **Prefix-less secrets under non-secret keys:** AWS Secret Access Keys, generic 32/40/64-char hex/base64 tokens, and bare passwords under harmless keys are not caught.
- **Glued tokens:** a token glued directly to a plain letter or digit without a token boundary or escape sequence (e.g., `abcghp_...`) is intentionally missed.
- **Accepted over-redaction:** everything after an unquoted secret on the same line (e.g. `token=abc user=joe` loses `user=joe`), harmless `value` fields in a text that also names a secret (such as `PATH` next to `API_TOKEN`), all quoted `value` fields in clipped text, all PEM blocks including public certificates, the first word after a `Bearer` line inside a JSON string, and JSON strings nested more than 8 levels deep that contain escapes.
- **Known gaps** (v3.2.0 leaks these too unless noted):
  - `--password S`, `password is S`, `-u user:S`
  - `<password>S</password>`
  - `["Authorization","Basic S"]` and `setHeader("X-Api-Key","S")`
  - `pwd=` and `pass=`
  - `API_KEY_PROD=` and similar suffixes in plain text
  - a raw `/` in a URL password (v3.2.0 hid some of these)
  - `\u0022`-escaped JSON keys
  - `\u`-escaped letters inside a key (v3.2.0 hid these)
  - quotes inside a Bearer value (v3.2.0 hid these)
  - `password::S`, `password://S`, `password=none,S`, `password: null` followed by an indented value, and a comment between a key and its value (v3.2.0 hid these)
  - a quoted key with escaped quotes that does not end in a secret word, such as `"password \"prod\""` (v3.2.0 hid these)
  - a `- key: a` list item whose value continues on the next line at the key's own indent (v3.2.0 hid some of these)
  - a plain number under a plural name such as `tokens[0]`, which is treated as a count (v3.2.0 hid some of these)
  - escaped tabs or colour codes outside a double-quoted JSON string, such as `{'msg': 'api_key\t=\tS'}`
- **Mitigation for unlabeled echoes:** secret-bearing HTTP endpoints suppress error bodies via `SUPPRESS_ERROR_BODY_PREFIXES`, `sanitizeErrorSnippet` scrubs the active `accessToken` literally, and webhook setup scrubs known secrets whole-field.

## Troubleshooting

- **Auth errors (`Augment credentials not found or invalid`):** run `omp login augment` to store credentials in OMP's encrypted `AuthStorage`, or export `AUGMENT_SESSION_AUTH` (synthetic example tenant: `https://tenant-one.augmentcode.com`).
- **Residents return 404 (or 403/501):** the tenant has Residents disabled or restricted. Other `/cosmos` views and tools continue to work.
- **Deep links are not clickable:** enable `extensionRenderers.assistantText` in OMP settings.
- **Hub shortcut does not respond or conflicts:** check the `session_start` warning, adjust `hubShortcut` in `/settings` -> Plugins -> `omp-augment`, and restart OMP.
- **Changes not visible after install, upgrade, or feature toggle:** restart running OMP sessions and verify with `omp plugin list --json`, `omp plugin config list omp-augment`, and `omp plugin config validate omp-augment`.

## Development & releasing

`omp-augment` has zero runtime npm `dependencies`. `cosmos/` uses only erased `import type` references to `@oh-my-pi/*` except the single dynamic `import("@oh-my-pi/pi-coding-agent/internal-urls")` in `cosmos/protocol-router-adapter.ts`; `provider/index.ts` imports `@oh-my-pi/pi-ai` at runtime, supplied by the OMP host. Pinned `@oh-my-pi/*` `devDependencies` are used only for local development and type checking. CI runs on Node.js 24+ (native TypeScript, `package.json#engines`: `>=24.0.0`).

```bash
npm run typecheck      # TypeScript 7 strict typecheck across all .ts entry points
npm run lint           # Type-aware ESLint 10 (--max-warnings=0)
npm run format:check   # Prettier 3 formatting check
npm test               # Full unit, integration, security-parity, and architecture suite
npm run test:redaction # Structured redaction, key formats, framing, and scaling suite
BUN_BE_BUN=1 omp ./tests/host/protocol-router-contract.mjs # Bun host contract gate for InternalUrlRouter
```

To verify this checkout inside the installed OMP, run the live probe from the repository root. It makes no model or Cosmos calls and prints `COSMOS_PROBE_OK` only when every check passes:

```bash
omp --mode rpc --no-session --no-extensions -e "$PWD/cosmos/index.ts" -e "$PWD/tests/host/live-checkout-probe.js" </dev/null 2>&1 | grep COSMOS_PROBE_OK
```

OMP's `/marketplace upgrade` only reinstalls when the catalog `version` advances (`omp plugin upgrade --force` reinstalls the same version; to roll back to a previous release tag, pin that tag such as `v3.0.1`). Before tagging or pushing a release, bump the version in all manifest and lockfile fields (verified by `npm test`):

1. `package.json` (`version` and `omp.version`)
2. `.omp-plugin/marketplace.json` (`metadata.version` and `plugins[0].version`)
3. `package-lock.json` (`version` and `packages[""].version`, via `npm install --package-lock-only`)

Then refresh and upgrade in OMP:

```bash
omp plugin marketplace update omp-augment
omp plugin upgrade omp-augment@omp-augment
```

_Last reviewed: 2026-12-31_
