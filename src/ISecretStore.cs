using System.Collections.Concurrent;

namespace Keep;

public sealed record StoredVersion(int Version, byte[] Envelope, SecretVersionStatus Status, DateTimeOffset CreatedAt, DateTimeOffset? RotatedAt);

/// <summary>Persisted form of a secret. <see cref="Etag"/> is bumped on every write for optimistic concurrency.</summary>
public sealed record StoredSecret(string Ref, int CurrentVersion, IReadOnlyList<StoredVersion> Versions, bool Revoked, long Etag);

/// <summary>Persistence for Keep. Envelopes are already encrypted by the time they reach the store.</summary>
public interface ISecretStore
{
    Task<StoredSecret?> GetAsync(string secretRef, CancellationToken ct);
    Task<IReadOnlyList<string>> ListRefsAsync(CancellationToken ct);

    /// <summary>Inserts a new secret; false if the ref already exists.</summary>
    Task<bool> TryCreateAsync(StoredSecret secret, CancellationToken ct);

    /// <summary>Replaces the secret if its stored Etag equals <paramref name="expectedEtag"/>; false otherwise.</summary>
    Task<bool> TryReplaceAsync(StoredSecret secret, long expectedEtag, CancellationToken ct);

    Task AddGrantAsync(string principal, string secretRef, CancellationToken ct);
    Task RemoveGrantAsync(string principal, string secretRef, CancellationToken ct);
    Task RemoveAllGrantsAsync(string secretRef, CancellationToken ct);
    Task<bool> HasGrantAsync(string principal, string secretRef, CancellationToken ct);
    Task<IReadOnlyList<string>> ListGrantsAsync(string secretRef, CancellationToken ct);
}

public sealed class InMemorySecretStore : ISecretStore
{
    private readonly ConcurrentDictionary<string, StoredSecret> _secrets = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<(string Principal, string Ref), byte> _grants = new();
    private readonly Lock _gate = new();

    public Task<StoredSecret?> GetAsync(string secretRef, CancellationToken ct)
        => Task.FromResult(_secrets.GetValueOrDefault(secretRef));

    public Task<IReadOnlyList<string>> ListRefsAsync(CancellationToken ct)
        => Task.FromResult<IReadOnlyList<string>>([.. _secrets.Keys]);

    public Task<bool> TryCreateAsync(StoredSecret secret, CancellationToken ct)
        => Task.FromResult(_secrets.TryAdd(secret.Ref, secret));

    public Task<bool> TryReplaceAsync(StoredSecret secret, long expectedEtag, CancellationToken ct)
    {
        lock (_gate)
        {
            if (!_secrets.TryGetValue(secret.Ref, out var current) || current.Etag != expectedEtag) return Task.FromResult(false);
            _secrets[secret.Ref] = secret;
            return Task.FromResult(true);
        }
    }

    public Task AddGrantAsync(string principal, string secretRef, CancellationToken ct) { _grants[(principal, secretRef)] = 0; return Task.CompletedTask; }
    public Task RemoveGrantAsync(string principal, string secretRef, CancellationToken ct) { _grants.TryRemove((principal, secretRef), out _); return Task.CompletedTask; }

    public Task RemoveAllGrantsAsync(string secretRef, CancellationToken ct)
    {
        foreach (var k in _grants.Keys.Where(k => k.Ref == secretRef)) _grants.TryRemove(k, out _);
        return Task.CompletedTask;
    }

    public Task<bool> HasGrantAsync(string principal, string secretRef, CancellationToken ct) => Task.FromResult(_grants.ContainsKey((principal, secretRef)));

    public Task<IReadOnlyList<string>> ListGrantsAsync(string secretRef, CancellationToken ct)
        => Task.FromResult<IReadOnlyList<string>>([.. _grants.Keys.Where(k => k.Ref == secretRef).Select(k => k.Principal).Order(StringComparer.Ordinal)]);
}
