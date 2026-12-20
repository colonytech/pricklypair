# pricklypair | agent authority without credential copying

- **date:** `2026-11-21`
- **scope:** self-hosted cli and http worker verified with ed25519 software checkpoints and virtual webauthn; physical fido hardware and external-service adapters follow on the integration track.

## functional model

an operator selects a finite, explicit authority envelope for an agent, and an enrolled physical checkpoint authorizes the delegation once. the agent's own ed25519 public key is recorded inside that approved operation. the worker persists that public key, policy, usage counter, expiry, and revocation state while the agent retains the matching private key in its own environment. every use signs a fresh canonical request binding world id, grant id, exact requested operation, audience, environment claim, resource, amount, unique request id, and short expiration.

the worker verifies the signature, enforces the policy graph, increments the usage counter atomically, and emits a decision receipt. zero master passwords, seed phrases, fido keys, or long-lived user credentials enter the agent environment. the delegated agent signing key stays protected in a local mode-`0600` pem file or hardware-backed keystore.

each grant enforces a bounded capability supporting a single operation, a fixed usage quota, a timed window, or persistent permission with expiry and explicit revocation. policies combine arbitrary finite predicates with `all`, `any`, and `at_least`. the reference worker caps grant lifetime at one year and `1,000,000` uses to keep authorization state bounded.

## cli route

create the agent's own key inside its environment:

```sh
pricklypair agent-keygen --file ./agent.pem
```

send only `agent.pem.pub` to the operator. the operator defines a closed conditional policy and issues a physical authorization request:

```sh
pricklypair delegate --public-key "$(cat ./agent.pem.pub)" --rule ./rules.json --ttl 2592000 --max-uses 200
```

the operator approves the temporary session through an enrolled fido, passkey, or dice checkpoint. once approved, the agent activates its grant from its own environment:

```sh
pricklypair agent-activate --key ./agent.pem --session https://WORKER/s/SESSION_ID
```

the agent receives a grant id, prepares a typed operation json file, and submits signed actions:

```sh
pricklypair agent-act --key ./agent.pem --origin https://WORKER --grant GRANT_ID --action ./action.json
```

the worker returns a signed policy decision containing the exact action digest and usage index. the operator inspects active grants with `pricklypair grants` and revokes any grant immediately via `pricklypair grant-revoke GRANT_ID`.

the deployment requires zero signup and zero centralized credential database. operators host the worker on any system with a stable https origin, while agents operate from independent hosts that reach the worker and guard their own signing keys.

## example institutional policy

```json
{
  "all": [
    { "operation_in": ["login", "read"] },
    { "audience_in": ["example.app"] },
    { "environment_in": ["agent:sandbox"] },
    { "resource_prefix": "account:" },
    { "amount_lte": 0 },
    { "time_before": 2000000000 }
  ]
}
```

every operation supplies `operation`, `audience`, `resource`, `environment`, and `amount_minor` for comparison against the closed policy using `all`, `any`, and `at_least` expressions.

## environment attribution and relying-service binding

in the worker protocol, `environment` and `resource` are agent-signed declarations validated against the grant policy. machine-bound institutional deployments pair these declarations with device attestation, workload identity, service-side token exchange, or a connector that verifies the target resource and executes the exact approved operation after checking the worker authorization receipt.

## agent-managed login

an agent prepares a login operation under an approved grant and receives a worker authorization receipt. service-specific adapters validate the receipt, origin, workload context, and resource before minting a sender-constrained, short-lived session token or executing a signed proxy action bound to the agent key.

## password manager and credential transfer

the universal cli serves as the control plane for local encrypted vault storage, checkpoint enrollment, and scoped agent authorization, with two explicit credential-handling modes controlled by the operator:

1. **credential brokering:** a customer-owned broker uses the stored credential internally to execute the approved operation through an authenticated service adapter and returns only the service response, keeping reusable secrets outside the agent environment.
2. **explicit sealed export:** an operator approves transfer of one credential to a designated agent recipient inside an x25519 authenticated sealed envelope, separate from public coordinates and subject to target-service expiry and revocation.

zero implicit credential export occurs in the worker.

## threat model

a peer holding copied public session metadata holds zero signing capability without the required physical witness or private agent key. once activated, a grant stays bounded by its policy scope, usage counter, expiry, and immediate revocation. full trust-independent verification layers signer attestations, auditable policy roots, physical checkpoint approval, fresh signatures, and authenticated transport validation into a single verified journey.

## verified test receipt

`test/agent-delegation.test.mjs` runs a full http worker with live ed25519 signatures, an approved dice-derived owner checkpoint, one-time grant activation, two independent signed agent actions, and nine negative-control rejections: activation before approval, wrong key, duplicate activation, prohibited operation, wrong audience, wrong declared environment, replay, usage exhaustion, and revoked grant. the worker persists only the public agent key.
