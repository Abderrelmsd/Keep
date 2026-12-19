# Keep

A secrets vault. It stores, retrieves and rotates secret values for authorized callers, encrypts them at rest with Cipher, and announces rotation and revocation on Mesh so anyone caching a value can drop it.

Keep is a pure vault: it hands the decrypted value to a caller allowed to see it. It does not proxy requests or call other systems.

## Install

```bash
dotnet add package Abderrelmsd.Keep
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
| `AllowInMemoryStore` | `false` | Allow the in-memory store outside the Development environment (see [Storage and multi-tenancy](#storage-and-multi-tenancy)) |

## Storage and multi-tenancy

Persistence goes through `ISecretStore` with optimistic concurrency (`Etag`). The default is in memory (lost on restart);
`AddKeepPostgresSecretStore(sp => dataSource)` makes secrets durable with `PostgresSecretStore` (create its three tables with
`PostgresSecretStore.SchemaSql(prefix)`). The store keeps only envelopes the vault already encrypted, so a database dump reveals no
value. To separate tenants, namespace the refs, for example `tenant/{id}/name`.

**Another database.** Implement `ISecretStore` for it and register it before `AddKeep`. The store must make `TryCreateAsync` and `TryReplaceAsync` atomic (replace only when the stored `Etag` equals the expected one), because rotation relies on that when two callers rotate at once. The `Abderrelmsd.Keep.Testing` package has the checks Keep relies on. It does not depend on any test framework, so call it from one test in your own test project (it also works against `PostgresSecretStore`):

```csharp
[Fact]
public Task My_store_satisfies_the_Keep_contract() =>
    SecretStoreContract.VerifyAsync(() => new MyDatabaseSecretStore(connectionString));
```

If anything fails, it throws a `ContractViolationException` listing every failed check. The checks use unique references, so a shared test database is fine.

**In-memory store outside Development.** When the app runs in a host (ASP.NET Core or the generic host) whose environment is not `Development`, and no `ISecretStore` is registered, the first use of the store throws `InvalidOperationException` instead of silently keeping secrets in memory. This happens when the store is first resolved, not at startup. To accept the in-memory store on purpose (for example in a demo), set the option:

```csharp
services.AddKeep(o => o.AllowInMemoryStore = true);
```

With no host (a plain `ServiceCollection`, as in unit tests), nothing is refused.

## Durable keys for Cipher

Cipher's default key store lives in memory, so keys (session signing, audit seals, encryption) would change on every restart and
differ between instances. `AddKeepPostgresKeyStore(sp => dataSource, o => o.RootKey = ...)`, called before `AddCipher`, replaces it
with `PostgresKeyStore`:

- Each key version is sealed with AES-256-GCM under a key derived (HKDF-SHA256) from the **root key**, the one secret that stays outside
  the database. Supply it from the environment or a cloud key manager. The associated data `keep.key|{id}|{version}` stops a sealed
  key being moved to another id or version, and a wrong root key fails loudly.
- Rotations are serialized across instances with an advisory lock, so versions stay dense and exactly one is active.
- Reads are cached for `CacheDuration` (1 minute by default); rotation and revocation elsewhere apply within that time.
- Create the table with `PostgresKeyStore.SchemaSql(table)`.

## Depends on

Cipher, Mesh.
