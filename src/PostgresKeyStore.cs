using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Cipher;
using Cipher.Keys;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Npgsql;

namespace Keep;

/// <summary>Options of <see cref="PostgresKeyStore"/>.</summary>
public sealed class KeepKeyStoreOptions
{
    /// <summary>
    /// The root secret every key is sealed under (at least 32 characters; the AES key is derived from it with HKDF-SHA256). It is the one
    /// secret that lives outside the database: supply it from the environment or a cloud key manager, never from a file in the repository.
    /// </summary>
    public string RootKey { get; set; } = "";

    /// <summary>The table, <c>table</c> or <c>schema.table</c>.</summary>
    public string Table { get; set; } = PostgresKeyStore.DefaultTable;

    /// <summary>How long a process reuses a key it read. Rotation and revocation by another process take effect within this time.</summary>
    public TimeSpan CacheDuration { get; set; } = TimeSpan.FromMinutes(1);
}

/// <summary>Seals key material with AES-256-GCM under a key derived from the root secret. The associated data binds a ciphertext to its key and version.</summary>
internal sealed class KeySealer
{
    private const int NonceSize = 12, TagSize = 16;
    private readonly byte[] _key;

    public KeySealer(string rootKey)
    {
        if (string.IsNullOrEmpty(rootKey) || rootKey.Length < 32)
            throw new CipherException("The Keep root key must be at least 32 characters (KeepKeyStoreOptions.RootKey).");
        _key = HKDF.DeriveKey(HashAlgorithmName.SHA256, Encoding.UTF8.GetBytes(rootKey), 32,
            salt: Encoding.UTF8.GetBytes("keep.root"), info: Encoding.UTF8.GetBytes("keep.key-material.v1"));
    }

    public byte[] Seal(string keyId, int version, byte[] material)
    {
        var sealedBytes = new byte[NonceSize + TagSize + material.Length];
        var nonce = sealedBytes.AsSpan(0, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(_key, TagSize);
        aes.Encrypt(nonce, material, sealedBytes.AsSpan(NonceSize + TagSize), sealedBytes.AsSpan(NonceSize, TagSize), Aad(keyId, version));
        return sealedBytes;
    }

    public byte[] Open(string keyId, int version, byte[] sealedBytes)
    {
        var material = new byte[sealedBytes.Length - NonceSize - TagSize];
        using var aes = new AesGcm(_key, TagSize);
        try
        {
            aes.Decrypt(sealedBytes.AsSpan(0, NonceSize), sealedBytes.AsSpan(NonceSize + TagSize), sealedBytes.AsSpan(NonceSize, TagSize), material,
                Aad(keyId, version));
        }
        catch (AuthenticationTagMismatchException)
        {
            throw new CipherDecryptionException($"Key {keyId}:{version} could not be opened: wrong root key, or the row was altered.");
        }
        return material;
    }

    private static byte[] Aad(string keyId, int version) => Encoding.UTF8.GetBytes($"keep.key|{keyId}|{version}");
}

/// <summary>
/// A durable Cipher <see cref="IKeyStore"/> on Postgres, so keys (token signing, audit seals, encryption) survive restarts and are shared by
/// every instance. Material is sealed under the root key (<see cref="KeepKeyStoreOptions.RootKey"/>); rotations are serialized across
/// instances with an advisory lock; reads are cached for <see cref="KeepKeyStoreOptions.CacheDuration"/>.
/// </summary>
public sealed class PostgresKeyStore : IKeyStore
{
    public const string DefaultTable = "keep_keys";

    private readonly NpgsqlDataSource _dataSource;
    private readonly KeySealer _sealer;
    private readonly KeepKeyStoreOptions _options;
    private readonly TimeProvider _time;
    private readonly string _table;
    private readonly ConcurrentDictionary<(string KeyId, int Version), (CryptoKey Key, DateTimeOffset Until)> _versions = new();
    private readonly ConcurrentDictionary<string, (CryptoKey Key, DateTimeOffset Until)> _active = new(StringComparer.Ordinal);

    public PostgresKeyStore(NpgsqlDataSource dataSource, IOptions<KeepKeyStoreOptions> options, TimeProvider time)
    {
        _dataSource = dataSource;
        _options = options.Value;
        _sealer = new KeySealer(_options.RootKey);
        _time = time;
        _table = QuoteTable(_options.Table);
    }

    /// <summary>The table's DDL (<paramref name="table"/>: <c>table</c> or <c>schema.table</c>).</summary>
    public static string SchemaSql(string table = DefaultTable) => $"""
        CREATE TABLE IF NOT EXISTS {QuoteTable(table)} (
          key_id     text        NOT NULL,
          version    integer     NOT NULL,
          kind       text        NOT NULL,
          material   bytea       NOT NULL,
          status     text        NOT NULL CHECK (status IN ('Active', 'Retired', 'Revoked')),
          created_at timestamptz NOT NULL,
          PRIMARY KEY (key_id, version)
        );
        """;

    public async Task<CryptoKey> GetActiveAsync(string keyId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(keyId);
        if (_active.TryGetValue(keyId, out var cached) && cached.Until > _time.GetUtcNow()) return cached.Key;

        await using var cmd = _dataSource.CreateCommand(
            $"SELECT version, kind, material, status, created_at FROM {_table} WHERE key_id = @id AND status = 'Active' ORDER BY version DESC LIMIT 1");
        cmd.Parameters.AddWithValue("id", keyId);
        var key = await ReadOneAsync(cmd, keyId, cancellationToken).ConfigureAwait(false) ?? throw new CipherKeyNotFoundException(keyId);
        _active[keyId] = (key, _time.GetUtcNow() + _options.CacheDuration);
        return key;
    }

    public async Task<CryptoKey> GetAsync(string keyId, int version, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(keyId);
        if (!_versions.TryGetValue((keyId, version), out var cached) || cached.Until <= _time.GetUtcNow())
        {
            await using var cmd = _dataSource.CreateCommand(
                $"SELECT version, kind, material, status, created_at FROM {_table} WHERE key_id = @id AND version = @version");
            cmd.Parameters.AddWithValue("id", keyId);
            cmd.Parameters.AddWithValue("version", version);
            var key = await ReadOneAsync(cmd, keyId, cancellationToken).ConfigureAwait(false) ?? throw new CipherKeyNotFoundException(keyId, version);
            cached = (key, _time.GetUtcNow() + _options.CacheDuration);
            _versions[(keyId, version)] = cached;
        }

        if (cached.Key.Status == KeyStatus.Revoked) throw new CipherKeyRevokedException(keyId, version);
        return cached.Key;
    }

    public async Task<CryptoKey> RotateAsync(string keyId, KeyKind kind = KeyKind.Symmetric, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(keyId);
        await using var connection = await _dataSource.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var tx = await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await LockAsync(connection, tx, keyId, cancellationToken).ConfigureAwait(false);

        int next;
        await using (var max = new NpgsqlCommand($"SELECT coalesce(max(version), 0) + 1 FROM {_table} WHERE key_id = @id", connection, tx))
        {
            max.Parameters.AddWithValue("id", keyId);
            next = (int)(await max.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!;
        }

        var key = new CryptoKey(keyId, next, kind, InMemoryKeyStore.Generate(kind), KeyStatus.Active, _time.GetUtcNow());
        await using (var retire = new NpgsqlCommand($"UPDATE {_table} SET status = 'Retired' WHERE key_id = @id AND status = 'Active'", connection, tx))
        {
            retire.Parameters.AddWithValue("id", keyId);
            await retire.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
        await using (var insert = new NpgsqlCommand(
            $"INSERT INTO {_table} (key_id, version, kind, material, status, created_at) VALUES (@id, @version, @kind, @material, 'Active', @at)", connection, tx))
        {
            insert.Parameters.AddWithValue("id", keyId);
            insert.Parameters.AddWithValue("version", next);
            insert.Parameters.AddWithValue("kind", kind.ToString());
            insert.Parameters.AddWithValue("material", _sealer.Seal(keyId, next, key.Material));
            insert.Parameters.AddWithValue("at", key.CreatedAt);
            await insert.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
        await tx.CommitAsync(cancellationToken).ConfigureAwait(false);

        _active[keyId] = (key, _time.GetUtcNow() + _options.CacheDuration);
        return key;
    }

    public async Task RevokeAsync(string keyId, int version, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(keyId);
        await using var cmd = _dataSource.CreateCommand($"UPDATE {_table} SET status = 'Revoked' WHERE key_id = @id AND version = @version");
        cmd.Parameters.AddWithValue("id", keyId);
        cmd.Parameters.AddWithValue("version", version);
        if (await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) == 0) throw new CipherKeyNotFoundException(keyId, version);
        _versions.TryRemove((keyId, version), out _);
        _active.TryRemove(keyId, out _);
    }

    private async Task<CryptoKey?> ReadOneAsync(NpgsqlCommand cmd, string keyId, CancellationToken ct)
    {
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false)) return null;
        var version = reader.GetInt32(0);
        return new CryptoKey(keyId, version, Enum.Parse<KeyKind>(reader.GetString(1)),
            _sealer.Open(keyId, version, reader.GetFieldValue<byte[]>(2)),
            Enum.Parse<KeyStatus>(reader.GetString(3)), reader.GetFieldValue<DateTimeOffset>(4));
    }

    private static async Task LockAsync(NpgsqlConnection connection, NpgsqlTransaction tx, string keyId, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("SELECT pg_advisory_xact_lock(hashtextextended('keep.key:' || @id, 0))", connection, tx);
        cmd.Parameters.AddWithValue("id", keyId);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static string QuoteTable(string table)
    {
        var parts = table.Split('.');
        if (parts.Length is < 1 or > 2 || parts.Any(p => !System.Text.RegularExpressions.Regex.IsMatch(p, "^[A-Za-z_][A-Za-z0-9_]{0,62}$")))
            throw new ArgumentException($"'{table}' is not a valid table name.");
        return string.Join('.', parts.Select(p => $"\"{p}\""));
    }
}

public static class KeepKeyStoreExtensions
{
    /// <summary>
    /// Makes Cipher's keys durable: registers <see cref="PostgresKeyStore"/> as the <see cref="IKeyStore"/>. Call before <c>AddCipher</c>
    /// (which keeps an <see cref="IKeyStore"/> registered first). Create the table with <see cref="PostgresKeyStore.SchemaSql"/>.
    /// </summary>
    public static IServiceCollection AddKeepPostgresKeyStore(this IServiceCollection services, Func<IServiceProvider, NpgsqlDataSource> dataSource,
        Action<KeepKeyStoreOptions> configure)
    {
        services.AddOptions<KeepKeyStoreOptions>().Configure(configure);
        services.TryAddSingleton(TimeProvider.System);
        services.RemoveAll<IKeyStore>();
        services.AddSingleton<IKeyStore>(sp => new PostgresKeyStore(dataSource(sp), sp.GetRequiredService<IOptions<KeepKeyStoreOptions>>(),
            sp.GetRequiredService<TimeProvider>()));
        return services;
    }
}
