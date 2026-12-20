# pricklypair chatgpt plugin

remote mcp server implementing oauth `2.1`, dynamic client registration, and streamable http on dedicated cloudflare worker `pricklypair-chatgpt` at `https://pricklypair.colony.technology/mcp`.

cloudflare deployment version `4e575134-87e0-4f54-9314-14e57c3e4266` verified live on `2026-11-22` across oauth issuer discovery, dcr, pkce metadata, bearer challenge, protected-resource metadata, terminal page, same-origin terminal script, and canonical space mono font. package `0.1.0` was imported as a private chatgpt plugin (`https://chatgpt.com/plugins/Plugin_90aeb77f1c388191813b9ede282d2345`), and package `0.1.1` adds the support url, directory subtitle, and five positive plus three negative review cases. live chatgpt oauth invocation and public directory submission are queued behind the owner passkey gate on the openai platform portal. see [`REVIEW.md`](REVIEW.md) for the reviewer fixture and verification cases.

the mcp surface exposes five tools: `request_permission`, `check_request`, `act`, `list_grants`, and `revoke_grant`.

each chatgpt oauth connection generates a distinct ed25519 agent identity and requests physical approval of the `connect` operation on the user's self-hosted worker. every subsequent delegated operation requires checkpoint approval. the oauth provider stores only the worker origin and agent signing identity while grant records, factor metadata, and authorization sessions stay on the user's worker. `act` returns a local signed authorization receipt; third-party service execution runs through dedicated service adapters.

run `npm test` in this directory. the integration suite invokes the installed `pricklypair` cli to initialize a temporary world with a fresh software dice checkpoint while leaving the operator's live worker untouched.

for deployment, provision an `OAUTH_KV` namespace in the target cloudflare account, update the namespace identifier in `wrangler.jsonc`, deploy `pricklypair-chatgpt`, and confirm dns while keeping the canonical `colony-site` worker intact. the oauth provider library handles dcr, pkce, signed issuer identification, resource-bound access tokens, and refresh credentials.

package submissions include only `plugin.json`, `mcp.json`, `assets/icon.svg`, and `assets/logo.png`, keeping private keys, developer settings, cloudflare tokens, temporary databases, and worker source excluded.

a chatgpt connection reaches each operator's worker over an independently authenticated https origin so browser approval stays on that worker; workers running on loopback expose their endpoint through the operator's authenticated public tunnel.

public mathematics and tools live at `npx speedrunpapi` and [colony.technology](https://colony.technology).
