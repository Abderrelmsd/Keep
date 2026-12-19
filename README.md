# Keep

A secrets vault. It stores, retrieves and rotates secret values for authorized callers, encrypts them at rest with Cipher, and announces rotation and revocation on Mesh so anyone caching a value can drop it.

Keep is a pure vault: it hands the decrypted value to a caller allowed to see it. It does not proxy requests or call other systems.

> **Status: early stage.** Keep currently holds secrets in memory only; there is no durable store yet, so secrets do not survive a restart. Use it for development and tests until a persistent store is added.

## Install

```bash
dotnet add package Keep
```

## Quick start

```csharp
services.AddCipher(); services.AddMesh(); services.AddKeep();

await admin.PutAsync("stripe/api-key", Encoding.UTF8.GetBytes(value));
await admin.GrantAsync("svc-billing", "stripe/api-key");              // exact principal + exact secret ref

var secret = await vault.GetAsync("svc-billing", "stripe/api-key");   // SecretValue(Version, Value)
await admin.RotateAsync("stripe/api-key", newValueYouSourced);        // v2 becomes current, v1 is marked Rotated
```

## Read side and admin side

- `ISecretVault` reads secrets. Most code only needs this one.
- `ISecretAdmin` puts, rotates and revokes secrets, manages grants, and re-encrypts after a master-key rotation.

Who may call the admin side is the host product's decision (for example a Passport permission); Keep does not decide it.

## Grants

A grant is an exact `(principal, secret ref)` pair. There are no patterns or prefixes. Grants can only be created for secrets that exist, which catches typos, and a denied read does not reveal whether the secret exists.

## Rotation and revocation

- **Rotation is on demand.** You obtain the new value from wherever it comes from; Keep then adds it as a new version, marks the previous one `Rotated`, and moves the current pointer in one atomic step. Old versions stay readable through `GetVersionAsync` until revoked, which gives you a window to verify old signatures.
- **Revocation is irreversible.** The ciphertext of every version is wiped and the grants are removed.

## Events

Published on Mesh:

| Event | When |
|---|---|
| `keep.secret-rotated` | A new version became current |
| `keep.secret-revoked` | A secret was revoked |
| `keep.secret-accessed` | A secret was read (principal and version, never the value). Can be turned off |

## How values are protected

Values are encrypted with AES-GCM through Cipher under a master key (`keep-master`, created automatically). The associated data is `keep|ref|version`, so a ciphertext copied to another secret or version fails to decrypt. After rotating the master key, `ReEncryptAllAsync` re-encrypts every version.

## Configuration

Section `Keep`.

| Option | Default | Meaning |
|---|---|---|
| `MasterKeyId` | `keep-master` | Cipher key name used to encrypt values at rest |
| `AutoCreateMasterKey` | `true` | Create the master key on first use if missing |
| `PublishAccessEvents` | `true` | Emit `keep.secret-accessed` on every read |
| `MaxConcurrencyRetries` | `3` | Optimistic-concurrency retries during rotation |

## Storage and multi-tenancy

Persistence goes through `ISecretStore` with optimistic concurrency (`Etag`). Only the in-memory store is included, so secrets are lost on restart until you supply a durable store. To separate tenants, namespace the refs, for example `tenant/{id}/name`.

## Depends on

Cipher, Mesh.
