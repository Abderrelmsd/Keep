using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Cipher;
using Keep.Testing;
using Mesh;

namespace Keep.Tests;

public class StoreGuardTests
{
    private sealed class FakeEnvironment(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "Tests";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private static ServiceProvider Build(string? environment, Action<KeepOptions>? configure = null)
    {
        var s = new ServiceCollection();
        s.AddLogging();
        s.AddCipher(o => o.AllowInMemoryKeyStore = true);
        s.AddMesh();
        s.AddKeep(configure);
        if (environment is not null) s.AddSingleton<IHostEnvironment>(new FakeEnvironment(environment));
        return s.BuildServiceProvider();
    }

    [Fact]
    public void In_memory_store_is_refused_in_production() =>
        Assert.Throws<InvalidOperationException>(() => Build("Production").GetRequiredService<ISecretStore>());

    [Fact]
    public void In_memory_store_is_refused_in_staging() =>
        Assert.Throws<InvalidOperationException>(() => Build("Staging").GetRequiredService<ISecretVault>());

    [Fact]
    public void In_memory_store_is_allowed_in_development() =>
        Assert.IsType<InMemorySecretStore>(Build("Development").GetRequiredService<ISecretStore>());

    [Fact]
    public void In_memory_store_is_allowed_in_production_when_opted_in() =>
        Assert.IsType<InMemorySecretStore>(Build("Production", o => o.AllowInMemoryStore = true).GetRequiredService<ISecretStore>());

    [Fact]
    public void In_memory_store_is_allowed_without_a_host() =>
        Assert.IsType<InMemorySecretStore>(Build(null).GetRequiredService<ISecretStore>());

    [Fact]
    public void A_registered_store_is_never_refused()
    {
        var s = new ServiceCollection();
        s.AddLogging();
        s.AddCipher(o => o.AllowInMemoryKeyStore = true);
        s.AddMesh();
        s.AddSingleton<ISecretStore>(new InMemorySecretStore());
        s.AddKeep();
        s.AddSingleton<IHostEnvironment>(new FakeEnvironment("Production"));
        using var sp = s.BuildServiceProvider();
        Assert.NotNull(sp.GetRequiredService<ISecretStore>());
    }
}

public class SecretStoreContractTests
{
    [Fact]
    public Task In_memory_store_satisfies_the_contract() => SecretStoreContract.VerifyAsync(() => new InMemorySecretStore());

    [Fact]
    public async Task A_store_that_ignores_etags_fails_the_contract()
    {
        var ex = await Assert.ThrowsAsync<ContractViolationException>(() => SecretStoreContract.VerifyAsync(() => new IgnoresEtags()));
        Assert.Contains("etag", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class IgnoresEtags : ISecretStore
    {
        private readonly InMemorySecretStore _inner = new();
        public Task<StoredSecret?> GetAsync(string secretRef, CancellationToken ct = default) => _inner.GetAsync(secretRef, ct);
        public Task<IReadOnlyList<string>> ListRefsAsync(CancellationToken ct = default) => _inner.ListRefsAsync(ct);
        public Task<bool> TryCreateAsync(StoredSecret secret, CancellationToken ct = default) => _inner.TryCreateAsync(secret, ct);
        public async Task<bool> TryReplaceAsync(StoredSecret secret, long expectedEtag, CancellationToken ct = default) =>
            await _inner.TryReplaceAsync(secret, (await _inner.GetAsync(secret.Ref, ct))?.Etag ?? expectedEtag, ct);
        public Task AddGrantAsync(string principal, string secretRef, CancellationToken ct = default) => _inner.AddGrantAsync(principal, secretRef, ct);
        public Task RemoveGrantAsync(string principal, string secretRef, CancellationToken ct = default) => _inner.RemoveGrantAsync(principal, secretRef, ct);
        public Task RemoveAllGrantsAsync(string secretRef, CancellationToken ct = default) => _inner.RemoveAllGrantsAsync(secretRef, ct);
        public Task<bool> HasGrantAsync(string principal, string secretRef, CancellationToken ct = default) => _inner.HasGrantAsync(principal, secretRef, ct);
        public Task<IReadOnlyList<string>> ListGrantsAsync(string secretRef, CancellationToken ct = default) => _inner.ListGrantsAsync(secretRef, ct);
    }
}
