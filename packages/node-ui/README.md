# @tjalve/minnex-node-ui

The settings of Minnex.Node as custom elements for any Minnex app (MIT): no framework, no styles to load.

| Element | Shows |
|---|---|
| `<minnex-node-pool>` | Multi-Node compute pool: per-Node enable/disable toggles, GPU/CPU and VRAM/core hardware summary, live items/s throughput, combined pool speed, active stage and warm model, queue ETA, registered apps, installed packs, connected model servers, and Node pairing. |
| `<minnex-node-network>` | Computer name, LAN and VPN/Tailscale addresses, advanced port/bind overrides, network access toggle, QR + 8-character pairing card with countdown, paired device list with per-device Remove, Pause AI jobs controls, remote compute sharing toggle, and sign-in autostart toggle. |
| `<minnex-node-packs>` | The packs of Node: state, size, license. Install, read and accept a license, remove. `app` is the app id recorded with an acceptance. `only` limits the list to pack ids, with commas. |
| `<minnex-node-backends>` | The model servers that the user adds, how many calls each takes at once and where that number comes from, and where each function runs: automatic, or a server, a model, and a limit. |
| `<minnex-node-location>` | Where the pack store is, a move to another folder with its progress, and the sync warning. |
| `<minnex-node-dashboard>` | Embeddable composite surface combining pool, network, packs, location, and model servers. |

## Use

A browser cannot reach the pipe or socket of Node, so the app's own server passes the calls on. Mount this behind the app's session check:

```ts
import { ensureNode } from "@tjalve/minnex-node-client";
import { nodeUiCall } from "@tjalve/minnex-node-ui/server";

const node = await ensureNode();

// In the app's server: `path` without the mount path and the query, `body` the raw bytes of the request.
const answer = await nodeUiCall(node, { method, path, body });
// Answer with answer.status, answer.contentType, and answer.body.
```

`nodeUiCall` passes only the settings routes of Node (`/v1/status`, `/v1/queue`, `/v1/network*`, `/v1/nodes*`, `/v1/pause`, `/v1/resume`, `/v1/packs*`, `/v1/backends*`, `/v1/functions`, `/v1/routes`); work, leases, and drain answer 404. It follows Node after an idle stop or a drain, and answers 503 with an error body when Node does not answer.

In the page:

```ts
import { defineMinnexNodeElements } from "@tjalve/minnex-node-ui";

defineMinnexNodeElements();
```

```html
<minnex-node-dashboard app="photos" base="/api/node"></minnex-node-dashboard>
```

Or mount individual panels:

```html
<minnex-node-pool base="/api/node"></minnex-node-pool>
<minnex-node-network base="/api/node"></minnex-node-network>
<minnex-node-packs app="photos"></minnex-node-packs>
<minnex-node-location></minnex-node-location>
<minnex-node-backends base="/api/node"></minnex-node-backends>
```

The elements read the host theme's `--ink`, `--ink-2`, `--ink-3`, `--line`, `--line-2`, `--accent`, `--card`, `--surface`, `--radius`, `--sans`, and `--mono` custom properties, and have built-in fallbacks. Shadow DOM parts include `section`, `summary`, `row`, `progress`, `pairing-card`, `qr`, `badge`, and `controls`.

## License

MIT.
