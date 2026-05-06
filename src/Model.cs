using System.Text;
using Mesh;

namespace Keep;

public enum SecretVersionStatus { Current, Rotated, Revoked }

/// <summary>Metadata about one version (never contains the value).</summary>
public sealed record SecretVersionInfo(string Ref, int Version, SecretVersionStatus Status, DateTimeOffset CreatedAt, DateTimeOffset? RotatedAt);

/// <summary>A decrypted secret. Treat as sensitive: don't log it, and don't cache it beyond a <see cref="SecretRotated"/>/<see cref="SecretRevoked"/> event.</summary>
public sealed record SecretValue(string Ref, int Version, byte[] Value)
{
    public string AsString() => Encoding.UTF8.GetString(Value);
    public override string ToString() => $"SecretValue({Ref} v{Version})"; // never print the value
}

[EventName("keep.secret-rotated")]
public sealed record SecretRotated(string Ref, int Version, int PreviousVersion);

[EventName("keep.secret-revoked")]
public sealed record SecretRevoked(string Ref);

[EventName("keep.secret-accessed")]
public sealed record SecretAccessed(string Ref, int Version, string Principal);

public class KeepException(string message) : Exception(message);
public sealed class SecretNotFoundException(string secretRef) : KeepException($"Secret '{secretRef}' does not exist or is revoked.");
public sealed class SecretAlreadyExistsException(string secretRef) : KeepException($"Secret '{secretRef}' already exists.");
public sealed class SecretAccessDeniedException(string principal, string secretRef) : KeepException($"Principal '{principal}' has no grant for secret '{secretRef}'.");
public sealed class SecretConcurrencyException(string secretRef) : KeepException($"Secret '{secretRef}' was modified concurrently; retry.");
