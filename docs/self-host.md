# self-host pricklypair

Use Node 24 with npm on the operator and recipient machines. Each machine keeps its own private state. The worker serves the browser client, checks approvals and stores the delivery journal. You can disconnect from package registries once installation is complete.

## Start the worker

```sh
npm install -g pricklypair@0.3.0
pricklypair init --origin http://localhost:8787
pricklypair worker
```

Leave the worker running. Open a second terminal under the same account. `curl http://localhost:8787/api/health` should return `"status":"ok"`. Use the same `PRICKLYPAIR_HOME` for every operator command. It defaults to `~/.local/share/pricklypair`.

### Docker Compose

```sh
git clone --branch v0.3.0 https://git.colony.technology/pricklypair.git
cd pricklypair
docker compose up --build -d --wait
docker compose exec worker pricklypair checkpoints
```

Compose initializes the worker on first boot. Prefix operator commands with `docker compose exec worker`. The non-root worker listens through `127.0.0.1:8787` on the host. The named volume `state` holds the database under `/data/state`. Keep the volume when you restart or upgrade. Install the recipient CLI separately.

### Use your own domain

Choose your permanent origin before you enroll a phone or a remote device. A phone opening localhost reaches the phone itself. Give the worker a stable HTTPS address the devices can reach. With Node, pass that origin to `init` and run `pricklypair worker --host 127.0.0.1 --port 8787`. With Compose, set `PRICKLYPAIR_ORIGIN=https://approval.example.org` in the project’s local `.env` before first boot. Substitute your own hostname.

Run an HTTPS reverse proxy on the host. For example, a Caddyfile can contain

```
approval.example.org {
    reverse_proxy 127.0.0.1:8787
}
```

Preserve the public Host and Origin. Keep enrollment URLs and session paths out of proxy logs. Restrict network access to your users. Check `/api/health` over HTTPS before issuing links. Your operator CLI remains local. Keep the same origin across restarts so the enrolled passkeys continue to work.

## Approve a request

```sh
pricklypair invite --kind any --label "my checkpoint"
```

Open the temporary link privately. Choose a FIDO security key, passkey or dice checkpoint. Compare the checkpoint ID on the device with the pending entry in your terminal. Replace the uppercase placeholders in the commands below.

```sh
pricklypair checkpoints
pricklypair approve CHECKPOINT_ID
pricklypair request --effect '{"operation":"login","target":"fixture"}' --json
```

Keep the returned `id` as SESSION_ID. Open the returned URL, check the operation and approve it. The page displays the receipt SHA-256 once the policy is satisfied. The receipt records your worker’s decision. An adapter that acts on that decision needs its own execution checks.

## Confirm delivery with zkqx

use synthetic decisions for this `zkqx/1` bound exchange pending independent review. verify both public setup records through an authenticated channel you already use. on the recipient machine run

```sh
npm install -g pricklypair@0.3.0
pricklypair zkqx prepare
```

Give the operator the printed SETUP. The private half stays on the receiving device. To run a local trial in a separate terminal, export `PRICKLYPAIR_HOME="$(mktemp -d)"` there before `prepare`. Keep that terminal for `receive`. Separate directories on one computer demonstrate the flow. Use independent machines for separate custody.

On the operator machine run

```sh
pricklypair zkqx send SESSION_ID --to SETUP
```

Keep the delivery `id`. Give the recipient the complete `pickup` string including the fragment after `#`. Verify the hostname and sender setup before opening it. The recipient can check the exact receipt digest from the approval page before releasing the proof.

```sh
pricklypair zkqx receive 'PICKUP_URL' --expect RECEIPT_SHA256
```

Use the receipt hash, distinct from the effect hash. Omit `--expect` to accept the digest from the authenticated sender. The receiver records the digest before returning the proof. On the operator machine run

```sh
pricklypair zkqx status DELIVERY_ID
```

Look for `confirmed` and compare the digest on each machine. Refresh the session page for the latest exchange. Each delivery has its own ID. A committed agent action from `agent-act` also has a receipt. Use the grant and request IDs from that receipt with a fresh setup.

```sh
pricklypair zkqx send --grant GRANT_ID --request REQUEST_ID --to SETUP
```

## What crosses the boundary

| zkqx/1 bound | Raw bytes |
|---|---:|
| Sender public setup | 32 |
| Receiver public setup | 64 |
| Encrypted receipt digest and tag | 48 |
| Receiver proof | 96 |
| Total | 240 |

The sender keeps a 128-byte verification statement locally. The table excludes URLs, routing identifiers, base64url encoding, JSON, HTTP and TLS. The frame contains only the SHA-256 digest of the canonical receipt. Keep the original receipt for comparison.

The worker serves the frame with `GET /api/zkqx/ID` and accepts a JSON object containing a base64url `proof` at `POST /api/zkqx/ID`. The designated verifier checks a bound proof of knowledge for this frame and receiver setup. The reference client derives the witness after authenticated decryption. A human reading the receipt, permanent storage and an external action each require separate evidence. The protocol is experimental and unaudited. Keep authorization decisions independent of delivery status.

## Recovery and upgrades

A setup lasts 24 hours. A delivery defaults to 900 seconds. Set `--ttl` from 60 through 3600 seconds on `send`. Use `pricklypair zkqx cancel DELIVERY_ID` to close a pending exchange. Cancellation closes the worker’s copy. Anyone who already fetched the frame may still hold it.

If the return trip fails, repeat the same receive command in the same recipient home before expiry. A saved reply can travel again. The sender records confirmation once. With a missing reply the worker shows `unconfirmed`. After expiry, cancellation, a digest mismatch or an interrupted open, prepare fresh keys and send the existing receipt again. Leave the original request and grant usage alone.

For an upgrade, stop the worker, close other processes using its state and keep a private backup of the entire directory or volume. Keep backups encrypted. Treat restored one-time setups and in-flight deliveries as spent. Start new exchanges with fresh keys. Preserve the origin and use the same directory with the new CLI. Run `pricklypair worker` for an existing world. With Compose, rebuild and restart in the same project. Check the world ID against the value you recorded before stopping.
