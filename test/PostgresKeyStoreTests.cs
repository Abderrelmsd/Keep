using System.Text;
using Cipher;
using Cipher.Keys;
using Microsoft.Extensions.Options;
using Npgsql;
using Testcontainers.PostgreSql;

namespace Keep.Tests;

public class KeySealerTests
{
    private const string Root = "a-root-secret-that-is-long-enough-123";

    [Fact]
    public void Sealed_material_opens_only_with_the_same_root_key_key_and_version()
    {
        var material = Encoding.UTF8.GetBytes("thirty-two bytes of key material");
        var sealedBytes = new KeySealer(Root).Seal("passport-session", 3, material);

        Assert.Equal(material, new KeySealer(Root).Open("passport-session", 3, sealedBytes));
        Assert.Throws<CipherDecryptionException>(() => new KeySealer(Root + "x").Open("passport-session", 3, sealedBytes));
        Assert.Throws<CipherDecryptionException>(() => new KeySealer(Root).Open("chronicle-seal", 3, sealedBytes));
        Assert.Throws<CipherDecryptionException>(() => new KeySealer(Root).Open("passport-session", 4, sealedBytes));
    }

    [Fact]
    public void A_short_root_key_is_refused()
        => Assert.Throws<CipherException>(() => new KeySealer("too short"));
}

public sealed class KeepPgFixture : IAsyncLifetime
{
    private PostgreSqlContainer? _container;
    public bool Available { get; private set; }
    public string Reason { get; private set; } = "Docker/Postgres unavailable";
    public NpgsqlDataSource? DataSource { get; private set; }

    public async ValueTask InitializeAsync()
    {
        try
        {
            _container = new PostgreSqlBuilder("postgres:17-alpine").Build();
            await _container.StartAsync();
            DataSource = NpgsqlDataSource.Create(_container.GetConnectionString());
            await using var cmd = DataSource.CreateCommand(PostgresKeyStore.SchemaSql() + PostgresSecretStore.SchemaSql());
            await cmd.ExecuteNonQueryAsync();
            Available = true;
        }
        catch (Exception ex) { Reason = "Docker/Postgres unavailable: " + ex.GetType().Name; }
    }

    public async ValueTask DisposeAsync()
    {
        if (DataSource is not null) await DataSource.DisposeAsync();
        if (_container is not null) await _container.DisposeAsync();
    }
}

public class PostgresKeyStoreTests(KeepPgFixture pg) : IClassFixture<KeepPgFixture>
{
    private PostgresKeyStore Store(string root = "a-root-secret-that-is-long-enough-123")
        => new(pg.DataSource!, Options.Create(new KeepKeyStoreOptions { RootKey = root, CacheDuration = TimeSpan.Zero }), TimeProvider.System);

    [Fact]
    public async Task Keys_survive_a_new_instance_and_rotation_keeps_old_versions_usable()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        var id = "key-" + Guid.NewGuid().ToString("N");
        var first = await Store().RotateAsync(id);
        var second = await Store().RotateAsync(id, KeyKind.EcdsaP256);

        var later = Store(); // a restarted process
        var active = await later.GetActiveAsync(id);
        Assert.Equal((2, KeyKind.EcdsaP256), (active.Version, active.Kind));
        Assert.Equal(second.Material, active.Material);
        var old = await later.GetAsync(id, 1);
        Assert.Equal(KeyStatus.Retired, old.Status);
        Assert.Equal(first.Material, old.Material); // compared by content (a tuple would compare the arrays by reference)
    }

    [Fact]
    public async Task Revoked_versions_are_refused_and_missing_keys_are_reported()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        var id = "key-" + Guid.NewGuid().ToString("N");
        var store = Store();
        await store.RotateAsync(id);
        await store.RevokeAsync(id, 1);

        await Assert.ThrowsAsync<CipherKeyRevokedException>(() => Store().GetAsync(id, 1));
        await Assert.ThrowsAsync<CipherKeyNotFoundException>(() => Store().GetActiveAsync(id));
        await Assert.ThrowsAsync<CipherKeyNotFoundException>(() => Store().GetActiveAsync("never-created"));
    }

    [Fact]
    public async Task Concurrent_rotations_from_several_instances_produce_distinct_versions_and_one_active()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        var id = "key-" + Guid.NewGuid().ToString("N");
        var versions = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Store().RotateAsync(id)));

        Assert.Equal(Enumerable.Range(1, 8), versions.Select(v => v.Version).Order());
        Assert.Equal(8, (await Store().GetActiveAsync(id)).Version);
    }

    [Fact]
    public async Task A_different_root_key_cannot_read_the_keys()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        var id = "key-" + Guid.NewGuid().ToString("N");
        await Store().RotateAsync(id);
        await Assert.ThrowsAsync<CipherDecryptionException>(() => Store("another-root-secret-that-is-long-enough").GetActiveAsync(id));
    }
}

public class PostgresSecretStoreTests(KeepPgFixture pg) : IClassFixture<KeepPgFixture>
{
    private static StoredSecret Secret(string id, int current, long etag, params (int Version, SecretVersionStatus Status)[] versions)
        => new(id, current, versions.Select(v => new StoredVersion(v.Version, [(byte)v.Version, 7, 7], v.Status, DateTimeOffset.UtcNow,
            v.Status == SecretVersionStatus.Rotated ? DateTimeOffset.UtcNow : null)).ToList(), false, etag);

    [Fact]
    public async Task Secrets_and_grants_survive_a_new_instance_and_writes_are_optimistic()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        var id = "ssh/" + Guid.NewGuid().ToString("N");
        var store = new PostgresSecretStore(pg.DataSource!);
        Assert.True(await store.TryCreateAsync(Secret(id, 1, 1, (1, SecretVersionStatus.Current)), default));
        Assert.False(await store.TryCreateAsync(Secret(id, 1, 1, (1, SecretVersionStatus.Current)), default));

        // A rotation written against a stale etag is refused; the current one succeeds.
        var rotated = Secret(id, 2, 2, (1, SecretVersionStatus.Rotated), (2, SecretVersionStatus.Current));
        Assert.False(await store.TryReplaceAsync(rotated, 7, default));
        Assert.True(await store.TryReplaceAsync(rotated, 1, default));

        await store.AddGrantAsync("svc-b", id, default);
        await store.AddGrantAsync("svc-a", id, default);
        await store.AddGrantAsync("svc-a", id, default);

        var later = new PostgresSecretStore(pg.DataSource!); // a restarted process
        var read = (await later.GetAsync(id, default))!;
        Assert.Equal((2, 2L), (read.CurrentVersion, read.Etag));
        Assert.Equal([SecretVersionStatus.Rotated, SecretVersionStatus.Current], read.Versions.Select(v => v.Status));
        Assert.Equal(new byte[] { 2, 7, 7 }, read.Versions[1].Envelope);
        Assert.Equal(["svc-a", "svc-b"], await later.ListGrantsAsync(id, default));
        Assert.True(await later.HasGrantAsync("svc-a", id, default));
        Assert.Contains(id, await later.ListRefsAsync(default));

        await later.RemoveAllGrantsAsync(id, default);
        Assert.False(await later.HasGrantAsync("svc-a", id, default));
        Assert.Null(await later.GetAsync("ssh/never", default));
    }
}
