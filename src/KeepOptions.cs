namespace Keep;

public sealed class KeepOptions
{
    public const string SectionName = "Keep";

    /// <summary>Cipher key name used to encrypt secret values at rest.</summary>
    public string MasterKeyId { get; set; } = "keep-master";

    /// <summary>Create the master key in Cipher's key store on first use if it doesn't exist.</summary>
    public bool AutoCreateMasterKey { get; set; } = true;

    /// <summary>Emit <see cref="SecretAccessed"/> on every read (feeds Chronicle/audit).</summary>
    public bool PublishAccessEvents { get; set; } = true;

    /// <summary>
    /// Allow the in-memory store outside the Development environment. By default Keep refuses it there, because secrets would be
    /// lost on every restart. Register your own <see cref="ISecretStore"/> instead.
    /// </summary>
    public bool AllowInMemoryStore { get; set; }

    /// <summary>Optimistic-concurrency retries for rotate.</summary>
    public int MaxConcurrencyRetries { get; set; } = 3;
}
