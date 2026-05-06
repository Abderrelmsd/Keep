using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using Cipher;
using Cipher.Encryption;
using Cipher.Keys;
using Mesh;

namespace Keep;

internal sealed class SecretVault(ISecretStore store, IEncryptionService encryption, IKeyStore keys, IEventBus bus, IOptions<KeepOptions> options, TimeProvider time)
    : ISecretVault, ISecretAdmin
{
    private readonly KeepOptions _o = options.Value;

    // ---- read ----------------------------------------------------------------------------------------------

    public async Task<SecretValue> GetAsync(string principal, string secretRef, CancellationToken ct = default)
    {
        await RequireGrant(principal, secretRef, ct);
        var secret = await LoadLive(secretRef, ct);
        return await Read(principal, secret, secret.CurrentVersion, ct);
    }

    public async Task<SecretValue> GetVersionAsync(string principal, string secretRef, int version, CancellationToken ct = default)
    {
        await RequireGrant(principal, secretRef, ct);
        return await Read(principal, await LoadLive(secretRef, ct), version, ct);
    }

    private async Task<SecretValue> Read(string principal, StoredSecret secret, int version, CancellationToken ct)
    {
        var v = secret.Versions.FirstOrDefault(x => x.Version == version && x.Status != SecretVersionStatus.Revoked)
            ?? throw new SecretNotFoundException(secret.Ref);
        var plain = await encryption.DecryptAsync(_o.MasterKeyId, v.Envelope, Aad(secret.Ref, version), ct);
        if (_o.PublishAccessEvents) await bus.PublishAsync(new SecretAccessed(secret.Ref, version, principal), cancellationToken: ct);
        return new SecretValue(secret.Ref, version, plain);
    }

    // ---- admin ---------------------------------------------------------------------------------------------

    public async Task<SecretVersionInfo> PutAsync(string secretRef, ReadOnlyMemory<byte> value, CancellationToken ct = default)
    {
        ValidateRef(secretRef);
        await EnsureMasterKey(ct);
        var now = time.GetUtcNow();
        var v1 = new StoredVersion(1, await encryption.EncryptAsync(_o.MasterKeyId, value, Aad(secretRef, 1), ct), SecretVersionStatus.Current, now, null);
        if (!await store.TryCreateAsync(new StoredSecret(secretRef, 1, [v1], false, 1), ct))
            throw new SecretAlreadyExistsException(secretRef);
        return Info(secretRef, v1);
    }

    public async Task<SecretVersionInfo> RotateAsync(string secretRef, ReadOnlyMemory<byte> newValue, CancellationToken ct = default)
    {
        await EnsureMasterKey(ct);
        for (var attempt = 0; ; attempt++)
        {
            var current = await LoadLive(secretRef, ct);
            var now = time.GetUtcNow();
            var next = current.Versions.Max(v => v.Version) + 1;
            var created = new StoredVersion(next, await encryption.EncryptAsync(_o.MasterKeyId, newValue, Aad(secretRef, next), ct), SecretVersionStatus.Current, now, null);

            // 1) new version, 2) mark the prior current as rotated, 3) flip the pointer — as one atomic replace.
            var versions = current.Versions
                .Select(v => v.Version == current.CurrentVersion ? v with { Status = SecretVersionStatus.Rotated, RotatedAt = now } : v)
                .Append(created).ToList();
            var updated = current with { CurrentVersion = next, Versions = versions, Etag = current.Etag + 1 };

            if (await store.TryReplaceAsync(updated, current.Etag, ct))
            {
                await bus.PublishAsync(new SecretRotated(secretRef, next, current.CurrentVersion), cancellationToken: ct);
                return Info(secretRef, created);
            }
            if (attempt >= _o.MaxConcurrencyRetries) throw new SecretConcurrencyException(secretRef);
        }
    }

    public async Task RevokeAsync(string secretRef, CancellationToken ct = default)
    {
        for (var attempt = 0; ; attempt++)
        {
            var current = await LoadLive(secretRef, ct);
            var wiped = current.Versions.Select(v => v with { Envelope = [], Status = SecretVersionStatus.Revoked }).ToList();
            var updated = current with { Versions = wiped, Revoked = true, Etag = current.Etag + 1 };
            if (await store.TryReplaceAsync(updated, current.Etag, ct)) break;
            if (attempt >= _o.MaxConcurrencyRetries) throw new SecretConcurrencyException(secretRef);
        }
        await store.RemoveAllGrantsAsync(secretRef, ct);
        await bus.PublishAsync(new SecretRevoked(secretRef), cancellationToken: ct);
    }

    public async Task<IReadOnlyList<SecretVersionInfo>> ListVersionsAsync(string secretRef, CancellationToken ct = default)
    {
        var s = await store.GetAsync(secretRef, ct) ?? throw new SecretNotFoundException(secretRef);
        return [.. s.Versions.Select(v => Info(secretRef, v)).OrderBy(v => v.Version)];
    }

    public async Task GrantAsync(string principal, string secretRef, CancellationToken ct = default)
    {
        ValidatePrincipal(principal);
        await LoadLive(secretRef, ct); // grants only on existing secrets: catches typos, since matching is exact
        await store.AddGrantAsync(principal, secretRef, ct);
    }

    public Task RevokeGrantAsync(string principal, string secretRef, CancellationToken ct = default)
        => store.RemoveGrantAsync(principal, secretRef, ct);

    public Task<IReadOnlyList<string>> ListGrantsAsync(string secretRef, CancellationToken ct = default)
        => store.ListGrantsAsync(secretRef, ct);

    public async Task<int> ReEncryptAllAsync(CancellationToken ct = default)
    {
        var active = (await keys.GetActiveAsync(_o.MasterKeyId, ct)).Version;
        var rewritten = 0;
        foreach (var r in await store.ListRefsAsync(ct))
        {
            for (var attempt = 0; attempt <= _o.MaxConcurrencyRetries; attempt++)
            {
                var s = await store.GetAsync(r, ct);
                if (s is null || s.Revoked) break;
                var changed = 0;
                var versions = new List<StoredVersion>();
                foreach (var v in s.Versions)
                {
                    if (v.Envelope.Length > 0 && encryption.GetKeyVersion(v.Envelope) != active)
                    {
                        versions.Add(v with { Envelope = await encryption.ReEncryptAsync(_o.MasterKeyId, v.Envelope, Aad(r, v.Version), ct) });
                        changed++;
                    }
                    else versions.Add(v);
                }
                if (changed == 0 || await store.TryReplaceAsync(s with { Versions = versions, Etag = s.Etag + 1 }, s.Etag, ct)) { rewritten += changed; break; }
            }
        }
        return rewritten;
    }

    // ---- helpers -------------------------------------------------------------------------------------------

    private async Task RequireGrant(string principal, string secretRef, CancellationToken ct)
    {
        ValidatePrincipal(principal);
        ValidateRef(secretRef);
        if (!await store.HasGrantAsync(principal, secretRef, ct)) throw new SecretAccessDeniedException(principal, secretRef);
    }

    private async Task<StoredSecret> LoadLive(string secretRef, CancellationToken ct)
    {
        var s = await store.GetAsync(secretRef, ct);
        return s is null || s.Revoked ? throw new SecretNotFoundException(secretRef) : s;
    }

    private async Task EnsureMasterKey(CancellationToken ct)
    {
        if (!_o.AutoCreateMasterKey) return;
        try { await keys.GetActiveAsync(_o.MasterKeyId, ct); }
        catch (CipherKeyNotFoundException) { await keys.RotateAsync(_o.MasterKeyId, KeyKind.Symmetric, ct); }
    }

    /// <summary>Binds ciphertext to its identity so an envelope can't be swapped between secrets or versions.</summary>
    private static byte[] Aad(string secretRef, int version) => Encoding.UTF8.GetBytes($"keep|{secretRef}|{version}");

    private static SecretVersionInfo Info(string secretRef, StoredVersion v) => new(secretRef, v.Version, v.Status, v.CreatedAt, v.RotatedAt);

    private static void ValidateRef(string r) { if (string.IsNullOrWhiteSpace(r)) throw new ArgumentException("Secret ref is required.", nameof(r)); }
    private static void ValidatePrincipal(string p) { if (string.IsNullOrWhiteSpace(p)) throw new ArgumentException("Principal is required.", nameof(p)); }
}
