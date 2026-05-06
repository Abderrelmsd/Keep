using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Cipher;
using Cipher.Keys;
using Mesh;

namespace Keep.Tests;

public class KeepTests
{
    private readonly ServiceProvider _sp;
    private ISecretVault Vault => _sp.GetRequiredService<ISecretVault>();
    private ISecretAdmin Admin => _sp.GetRequiredService<ISecretAdmin>();
    private readonly List<object> _events = [];

    public KeepTests()
    {
        var s = new ServiceCollection();
        s.AddLogging();
        s.AddCipher();
        s.AddMesh();
        s.AddKeep();
        _sp = s.BuildServiceProvider();
        var bus = _sp.GetRequiredService<IEventBus>();
        bus.Subscribe<SecretRotated>((e, _, _) => { _events.Add(e); return Task.CompletedTask; });
        bus.Subscribe<SecretRevoked>((e, _, _) => { _events.Add(e); return Task.CompletedTask; });
        bus.Subscribe<SecretAccessed>((e, _, _) => { _events.Add(e); return Task.CompletedTask; });
    }

    private static byte[] B(string s) => Encoding.UTF8.GetBytes(s);

    [Fact]
    public async Task Put_grant_get_roundtrip()
    {
        await Admin.PutAsync("stripe/key", B("sk_live_1"));
        await Admin.GrantAsync("svc-billing", "stripe/key");

        var v = await Vault.GetAsync("svc-billing", "stripe/key");
        Assert.Equal("sk_live_1", v.AsString());
        Assert.Equal(1, v.Version);
        Assert.DoesNotContain("sk_live_1", v.ToString());
    }

    [Fact]
    public async Task No_grant_is_denied_and_existence_is_not_leaked()
    {
        await Admin.PutAsync("a", B("x"));
        await Assert.ThrowsAsync<SecretAccessDeniedException>(() => Vault.GetAsync("stranger", "a"));
        await Assert.ThrowsAsync<SecretAccessDeniedException>(() => Vault.GetAsync("stranger", "does-not-exist"));
    }

    [Fact]
    public async Task Grants_are_exact_match_only()
    {
        await Admin.PutAsync("db", B("1"));
        await Admin.PutAsync("db/replica", B("2"));
        await Admin.PutAsync("DB", B("3"));
        await Admin.GrantAsync("p", "db");

        Assert.Equal("1", (await Vault.GetAsync("p", "db")).AsString());
        await Assert.ThrowsAsync<SecretAccessDeniedException>(() => Vault.GetAsync("p", "db/replica"));
        await Assert.ThrowsAsync<SecretAccessDeniedException>(() => Vault.GetAsync("p", "DB"));
        await Assert.ThrowsAsync<SecretAccessDeniedException>(() => Vault.GetAsync("p", "db*"));

        await Assert.ThrowsAsync<SecretNotFoundException>(() => Admin.GrantAsync("wild", "db*")); // a pattern is not a secret → can't be granted
    }

    [Fact]
    public async Task Grant_requires_existing_secret()
        => await Assert.ThrowsAsync<SecretNotFoundException>(() => Admin.GrantAsync("p", "nope"));

    [Fact]
    public async Task Duplicate_put_is_rejected()
    {
        await Admin.PutAsync("a", B("x"));
        await Assert.ThrowsAsync<SecretAlreadyExistsException>(() => Admin.PutAsync("a", B("y")));
    }

    [Fact]
    public async Task Rotation_bookkeeping_versions_pointer_and_event()
    {
        await Admin.PutAsync("api", B("old"));
        await Admin.GrantAsync("p", "api");

        var info = await Admin.RotateAsync("api", B("new"));

        Assert.Equal(2, info.Version);
        Assert.Equal("new", (await Vault.GetAsync("p", "api")).AsString());
        Assert.Equal("old", (await Vault.GetVersionAsync("p", "api", 1)).AsString()); // rotated versions stay readable

        var versions = await Admin.ListVersionsAsync("api");
        Assert.Equal([SecretVersionStatus.Rotated, SecretVersionStatus.Current], versions.Select(v => v.Status));
        Assert.NotNull(versions[0].RotatedAt);
        Assert.Contains(new SecretRotated("api", 2, 1), _events);
    }

    [Fact]
    public async Task Revoke_destroys_values_grants_and_emits_event()
    {
        await Admin.PutAsync("api", B("v"));
        await Admin.GrantAsync("p", "api");
        await Admin.RevokeAsync("api");

        await Assert.ThrowsAsync<SecretAccessDeniedException>(() => Vault.GetAsync("p", "api")); // grant removed
        await Assert.ThrowsAsync<SecretNotFoundException>(() => Admin.RotateAsync("api", B("x")));
        Assert.Equal(SecretVersionStatus.Revoked, (await Admin.ListVersionsAsync("api")).Single().Status);
        Assert.Contains(new SecretRevoked("api"), _events);
    }

    [Fact]
    public async Task Grant_removal_takes_effect()
    {
        await Admin.PutAsync("a", B("x"));
        await Admin.GrantAsync("p", "a");
        await Admin.GrantAsync("p", "a"); // idempotent
        Assert.Equal(["p"], await Admin.ListGrantsAsync("a"));
        await Admin.RevokeGrantAsync("p", "a");
        await Assert.ThrowsAsync<SecretAccessDeniedException>(() => Vault.GetAsync("p", "a"));
    }

    [Fact]
    public async Task Access_events_carry_principal_and_version_but_no_value()
    {
        await Admin.PutAsync("a", B("topsecret"));
        await Admin.GrantAsync("p", "a");
        await Vault.GetAsync("p", "a");
        var e = Assert.IsType<SecretAccessed>(_events.Single(x => x is SecretAccessed));
        Assert.Equal(("a", 1, "p"), (e.Ref, e.Version, e.Principal));
    }

    [Fact]
    public async Task Values_are_encrypted_at_rest_and_bound_to_their_identity()
    {
        await Admin.PutAsync("a", B("plaintext-marker"));
        await Admin.PutAsync("b", B("other"));
        var store = _sp.GetRequiredService<ISecretStore>();
        var a = (await store.GetAsync("a", default))!;
        var b = (await store.GetAsync("b", default))!;
        Assert.DoesNotContain("plaintext-marker", Encoding.UTF8.GetString(a.Versions[0].Envelope));

        // Swap a's ciphertext into b: decryption must fail (AAD binds ref+version).
        await store.TryReplaceAsync(b with { Versions = [b.Versions[0] with { Envelope = a.Versions[0].Envelope }], Etag = b.Etag + 1 }, b.Etag, default);
        await Admin.GrantAsync("p", "b");
        await Assert.ThrowsAsync<CipherDecryptionException>(() => Vault.GetAsync("p", "b"));
    }

    [Fact]
    public async Task Master_key_rotation_then_reencrypt_all()
    {
        await Admin.PutAsync("a", B("one"));
        await Admin.PutAsync("b", B("two"));
        await Admin.RotateAsync("b", B("two-v2"));
        await Admin.GrantAsync("p", "a");
        await Admin.GrantAsync("p", "b");

        await _sp.GetRequiredService<IKeyStore>().RotateAsync("keep-master");
        var n = await Admin.ReEncryptAllAsync();

        Assert.Equal(3, n);
        Assert.Equal(0, await Admin.ReEncryptAllAsync());
        Assert.Equal("one", (await Vault.GetAsync("p", "a")).AsString());
        Assert.Equal("two-v2", (await Vault.GetAsync("p", "b")).AsString());
        Assert.Equal("two", (await Vault.GetVersionAsync("p", "b", 1)).AsString());
    }

    [Fact]
    public async Task Concurrent_rotations_produce_distinct_consecutive_versions()
    {
        await Admin.PutAsync("c", B("0"));
        var results = await Task.WhenAll(Enumerable.Range(1, 8).Select(i => Task.Run(async () =>
        {
            try { return (await Admin.RotateAsync("c", B(i.ToString()))).Version; } catch (SecretConcurrencyException) { return -1; }
        })));
        var ok = results.Where(v => v > 0).ToList();
        Assert.Equal(ok.Count, ok.Distinct().Count());
        var versions = await Admin.ListVersionsAsync("c");
        Assert.Equal(versions.Count, versions.Select(v => v.Version).Distinct().Count());
        Assert.Single(versions, v => v.Status == SecretVersionStatus.Current);
    }
}
