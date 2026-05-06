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

    /// <summary>Optimistic-concurrency retries for rotate.</summary>
    public int MaxConcurrencyRetries { get; set; } = 3;
}
