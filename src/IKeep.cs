namespace Keep;

/// <summary>Read side: what application code uses to obtain secrets. Requires an exact (principal, secretRef) grant.</summary>
public interface ISecretVault
{
    /// <summary>The current value. Denied (without revealing whether the secret exists) when the principal has no grant.</summary>
    /// <exception cref="SecretAccessDeniedException"/>
    /// <exception cref="SecretNotFoundException"/>
    Task<SecretValue> GetAsync(string principal, string secretRef, CancellationToken cancellationToken = default);

    /// <summary>A specific version — Current or Rotated (e.g. to verify signatures made before a rotation). Revoked versions are gone.</summary>
    Task<SecretValue> GetVersionAsync(string principal, string secretRef, int version, CancellationToken cancellationToken = default);
}

/// <summary>Management side: creation, rotation, revocation and grants. Expose only to trusted administrative code paths.</summary>
public interface ISecretAdmin
{
    /// <summary>Creates version 1.</summary>
    /// <exception cref="SecretAlreadyExistsException"/>
    Task<SecretVersionInfo> PutAsync(string secretRef, ReadOnlyMemory<byte> value, CancellationToken cancellationToken = default);

    /// <summary>
    /// Version bookkeeping only: stores <paramref name="newValue"/> (sourced by the caller) as the next version, marks the
    /// previous version Rotated, flips the current pointer and emits <see cref="SecretRotated"/>.
    /// </summary>
    Task<SecretVersionInfo> RotateAsync(string secretRef, ReadOnlyMemory<byte> newValue, CancellationToken cancellationToken = default);

    /// <summary>Destroys every version's ciphertext, removes all grants and emits <see cref="SecretRevoked"/>. Irreversible.</summary>
    Task RevokeAsync(string secretRef, CancellationToken cancellationToken = default);

    Task<IReadOnlyList<SecretVersionInfo>> ListVersionsAsync(string secretRef, CancellationToken cancellationToken = default);

    /// <summary>Grants exactly (<paramref name="principal"/>, <paramref name="secretRef"/>) — no patterns or prefixes. Idempotent.</summary>
    Task GrantAsync(string principal, string secretRef, CancellationToken cancellationToken = default);

    Task RevokeGrantAsync(string principal, string secretRef, CancellationToken cancellationToken = default);

    Task<IReadOnlyList<string>> ListGrantsAsync(string secretRef, CancellationToken cancellationToken = default);

    /// <summary>After rotating the master key in Cipher, re-encrypts every stored version under the active master key. Returns how many were rewritten.</summary>
    Task<int> ReEncryptAllAsync(CancellationToken cancellationToken = default);
}
