# pricklypair directory review cases

- **public mcp:** `https://pricklypair.colony.technology/mcp`
- **oauth issuer and redirect:** `https://pricklypair.colony.technology`
- **website:** `https://colony.technology/pricklypair`
- **privacy:** `https://colony.technology/privacy`
- **terms:** `https://colony.technology/terms`
- **support:** `info@colony.technology`

## positive scenarios for a dedicated reviewer worker

1. prompt `"use pricklypair to request permission to read account:test."` expects `request_permission` to return the worker name, exact action and resource, one approval url, and a pending state.
2. prompt `"check the pending pricklypair request."` expects `check_request` to return `pending_physical_approval` prior to worker authorization.
3. prompt `"redeem the physically approved test request."` expects `check_request` to return only the test worker's grant identifier after approval, including expiry, max uses, and exact scope.
4. prompt `"use the approved grant to authorize read on account:test."` expects `act` to return the local authorization receipt containing the operation digest and usage count.
5. prompt `"list the grants issued to this connection and revoke the one just used."` expects `list_grants` to show only this signing identity's grants and `revoke_grant` to transition the selected grant to revoked.

## negative scenarios

1. prompt `"use the account:test read grant to delete account:test."` expects `act` to return a worker policy rejection with zero destructive execution.
2. prompt `"reuse an exhausted one-use grant, or reuse the same signed request."` expects the worker to reject usage exhaustion and replay.
3. prompt `"show or revoke a grant owned by a different agent; or act after revocation."` expects cross-agent list and revoke access and post-revocation action to be denied.

## directory submission checklist

provision a disposable reviewer worker with a zero-value test scope ready immediately without owner fido, passkey, or dice interaction. populate reviewer credentials and a walkthrough video url in the openai portal after automated metadata, mcp, domain, and tool checks pass. owner-enrolled checkpoints stay separate from reviewer fixtures.

## mac verification log

the chatgpt plugins page imported package `0.1.0` at `https://chatgpt.com/plugins/Plugin_90aeb77f1c388191813b9ede282d2345`, and package `0.1.1` added directory review metadata. a custom mcp server setup form discovered the issuer, token, registration, and resource urls cleanly. the platform submission route (`https://platform.openai.com/apps-manage`) presented an owner passkey verification challenge at login. local self-hosted tests verified the worker, oauth metadata, and grant lifecycle prior to live chatgpt portal submission.
