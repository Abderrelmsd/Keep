using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace Keep;

/// <summary>
/// A durable <see cref="ISecretStore"/> on Postgres, so secrets survive restarts and are shared by every instance. It stores what the vault
/// hands it: envelopes are already encrypted (AES-GCM through Cipher, under the <c>keep-master</c> key) before they reach the store.
/// Writes are optimistic: a replace succeeds only when the stored etag is the one the vault read.
/// </summary>
public sealed class PostgresSecretStore(NpgsqlDataSource dataSource, string tablePrefix = PostgresSecretStore.DefaultPrefix) : ISecretStore
{
    public const string DefaultPrefix = "keep_secret";

    private readonly string _secrets = Quote(tablePrefix + "s");
    private readonly string _versions = Quote(tablePrefix + "_versions");
    private readonly string _grants = Quote(tablePrefix + "_grants");

    /// <summary>The tables' DDL (<paramref name="tablePrefix"/>: <c>prefix</c> or <c>schema.prefix</c>).</summary>
    public static string SchemaSql(string tablePrefix = DefaultPrefix) => $"""
        CREATE TABLE IF NOT EXISTS {Quote(tablePrefix + "s")} (
          ref             text    PRIMARY KEY,
          current_version integer NOT NULL,
          revoked         boolean NOT NULL DEFAULT false,
          etag            bigint  NOT NULL
        );
        CREATE TABLE IF NOT EXISTS {Quote(tablePrefix + "_versions")} (
          ref        text        NOT NULL REFERENCES {Quote(tablePrefix + "s")} (ref) ON DELETE CASCADE,
          version    integer     NOT NULL,
          envelope   bytea       NOT NULL,
          status     text        NOT NULL CHECK (status IN ('Current', 'Rotated', 'Revoked')),
          created_at timestamptz NOT NULL,
          rotated_at timestamptz,
          PRIMARY KEY (ref, version)
        );
        CREATE TABLE IF NOT EXISTS {Quote(tablePrefix + "_grants")} (
          principal text NOT NULL,
          ref       text NOT NULL,
          PRIMARY KEY (principal, ref)
        );
        """;

    public async Task<StoredSecret?> GetAsync(string secretRef, CancellationToken ct)
    {
        await using var connection = await dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await ReadAsync(connection, null, secretRef, ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<string>> ListRefsAsync(CancellationToken ct)
    {
        await using var cmd = dataSource.CreateCommand($"SELECT ref FROM {_secrets} ORDER BY ref");
        var refs = new List<string>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false)) refs.Add(r.GetString(0));
        return refs;
    }

    public async Task<bool> TryCreateAsync(StoredSecret secret, CancellationToken ct)
    {
        await using var connection = await dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await connection.BeginTransactionAsync(ct).ConfigureAwait(false);
        await using (var insert = new NpgsqlCommand(
            $"INSERT INTO {_secrets} (ref, current_version, revoked, etag) VALUES (@ref, @current, @revoked, @etag) ON CONFLICT (ref) DO NOTHING", connection, tx))
        {
            insert.Parameters.AddWithValue("ref", secret.Ref);
            insert.Parameters.AddWithValue("current", secret.CurrentVersion);
            insert.Parameters.AddWithValue("revoked", secret.Revoked);
            insert.Parameters.AddWithValue("etag", secret.Etag);
            if (await insert.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 0) return false;
        }
        await WriteVersionsAsync(connection, tx, secret, ct).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);
        return true;
    }

    public async Task<bool> TryReplaceAsync(StoredSecret secret, long expectedEtag, CancellationToken ct)
    {
        await using var connection = await dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await connection.BeginTransactionAsync(ct).ConfigureAwait(false);
        await using (var update = new NpgsqlCommand(
            $"UPDATE {_secrets} SET current_version = @current, revoked = @revoked, etag = @etag WHERE ref = @ref AND etag = @expected", connection, tx))
        {
            update.Parameters.AddWithValue("ref", secret.Ref);
            update.Parameters.AddWithValue("current", secret.CurrentVersion);
            update.Parameters.AddWithValue("revoked", secret.Revoked);
            update.Parameters.AddWithValue("etag", secret.Etag);
            update.Parameters.AddWithValue("expected", expectedEtag);
            if (await update.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 0) return false;
        }
        await using (var delete = new NpgsqlCommand($"DELETE FROM {_versions} WHERE ref = @ref", connection, tx))
        {
            delete.Parameters.AddWithValue("ref", secret.Ref);
            await delete.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        await WriteVersionsAsync(connection, tx, secret, ct).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);
        return true;
    }

    public Task AddGrantAsync(string principal, string secretRef, CancellationToken ct)
        => ExecuteAsync($"INSERT INTO {_grants} (principal, ref) VALUES (@p, @ref) ON CONFLICT DO NOTHING", principal, secretRef, ct);

    public Task RemoveGrantAsync(string principal, string secretRef, CancellationToken ct)
        => ExecuteAsync($"DELETE FROM {_grants} WHERE principal = @p AND ref = @ref", principal, secretRef, ct);

    public Task RemoveAllGrantsAsync(string secretRef, CancellationToken ct)
        => ExecuteAsync($"DELETE FROM {_grants} WHERE ref = @ref", null, secretRef, ct);

    public async Task<bool> HasGrantAsync(string principal, string secretRef, CancellationToken ct)
    {
        await using var cmd = dataSource.CreateCommand($"SELECT EXISTS (SELECT 1 FROM {_grants} WHERE principal = @p AND ref = @ref)");
        cmd.Parameters.AddWithValue("p", principal);
        cmd.Parameters.AddWithValue("ref", secretRef);
        return (bool)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
    }

    public async Task<IReadOnlyList<string>> ListGrantsAsync(string secretRef, CancellationToken ct)
    {
        await using var cmd = dataSource.CreateCommand($"SELECT principal FROM {_grants} WHERE ref = @ref ORDER BY principal COLLATE \"C\"");
        cmd.Parameters.AddWithValue("ref", secretRef);
        var principals = new List<string>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false)) principals.Add(r.GetString(0));
        return principals;
    }

    private async Task<StoredSecret?> ReadAsync(NpgsqlConnection connection, NpgsqlTransaction? tx, string secretRef, CancellationToken ct)
    {
        int current;
        bool revoked;
        long etag;
        await using (var cmd = new NpgsqlCommand($"SELECT current_version, revoked, etag FROM {_secrets} WHERE ref = @ref", connection, tx))
        {
            cmd.Parameters.AddWithValue("ref", secretRef);
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            if (!await r.ReadAsync(ct).ConfigureAwait(false)) return null;
            (current, revoked, etag) = (r.GetInt32(0), r.GetBoolean(1), r.GetInt64(2));
        }
        var versions = new List<StoredVersion>();
        await using (var cmd = new NpgsqlCommand(
            $"SELECT version, envelope, status, created_at, rotated_at FROM {_versions} WHERE ref = @ref ORDER BY version", connection, tx))
        {
            cmd.Parameters.AddWithValue("ref", secretRef);
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
                versions.Add(new StoredVersion(r.GetInt32(0), r.GetFieldValue<byte[]>(1), Enum.Parse<SecretVersionStatus>(r.GetString(2)),
                    r.GetFieldValue<DateTimeOffset>(3), r.IsDBNull(4) ? null : r.GetFieldValue<DateTimeOffset>(4)));
        }
        return new StoredSecret(secretRef, current, versions, revoked, etag);
    }

    private async Task WriteVersionsAsync(NpgsqlConnection connection, NpgsqlTransaction tx, StoredSecret secret, CancellationToken ct)
    {
        foreach (var v in secret.Versions)
        {
            await using var cmd = new NpgsqlCommand(
                $"INSERT INTO {_versions} (ref, version, envelope, status, created_at, rotated_at) VALUES (@ref, @v, @e, @s, @c, @r)", connection, tx);
            cmd.Parameters.AddWithValue("ref", secret.Ref);
            cmd.Parameters.AddWithValue("v", v.Version);
            cmd.Parameters.AddWithValue("e", v.Envelope);
            cmd.Parameters.AddWithValue("s", v.Status.ToString());
            cmd.Parameters.AddWithValue("c", v.CreatedAt);
            cmd.Parameters.AddWithValue("r", NpgsqlTypes.NpgsqlDbType.TimestampTz, (object?)v.RotatedAt ?? DBNull.Value);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    private async Task ExecuteAsync(string sql, string? principal, string secretRef, CancellationToken ct)
    {
        await using var cmd = dataSource.CreateCommand(sql);
        if (principal is not null) cmd.Parameters.AddWithValue("p", principal);
        cmd.Parameters.AddWithValue("ref", secretRef);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static string Quote(string table)
    {
        var parts = table.Split('.');
        if (parts.Length is < 1 or > 2 || parts.Any(p => !System.Text.RegularExpressions.Regex.IsMatch(p, "^[A-Za-z_][A-Za-z0-9_]{0,62}$")))
            throw new ArgumentException($"'{table}' is not a valid table name.");
        return string.Join('.', parts.Select(p => $"\"{p}\""));
    }
}

public static class PostgresSecretStoreServiceCollectionExtensions
{
    /// <summary>
    /// Makes Keep's secrets durable: registers <see cref="PostgresSecretStore"/> as the <see cref="ISecretStore"/>. Create the tables with
    /// <see cref="PostgresSecretStore.SchemaSql"/>.
    /// </summary>
    public static IServiceCollection AddKeepPostgresSecretStore(this IServiceCollection services, Func<IServiceProvider, NpgsqlDataSource> dataSource,
        string tablePrefix = PostgresSecretStore.DefaultPrefix)
    {
        services.RemoveAll<ISecretStore>();
        services.AddSingleton<ISecretStore>(sp => new PostgresSecretStore(dataSource(sp), tablePrefix));
        return services;
    }
}
