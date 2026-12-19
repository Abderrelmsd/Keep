using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Keep;

public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="ISecretVault"/> and <see cref="ISecretAdmin"/>. Requires Cipher (<c>AddCipher</c>) and Mesh
    /// (<c>AddMesh</c>); uses <see cref="InMemorySecretStore"/> unless an <see cref="ISecretStore"/> is registered first. Outside the
    /// Development environment the in-memory store is refused unless <see cref="KeepOptions.AllowInMemoryStore"/> is set.
    /// </summary>
    public static IServiceCollection AddKeep(this IServiceCollection services, Action<KeepOptions>? configure = null)
    {
        var b = services.AddOptions<KeepOptions>();
        if (configure is not null) b.Configure(configure);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<ISecretStore>(sp =>
        {
            InMemoryGuard.Check(sp, sp.GetRequiredService<IOptions<KeepOptions>>().Value.AllowInMemoryStore);
            return new InMemorySecretStore();
        });
        services.TryAddSingleton<SecretVault>();
        services.TryAddSingleton<ISecretVault>(sp => sp.GetRequiredService<SecretVault>());
        services.TryAddSingleton<ISecretAdmin>(sp => sp.GetRequiredService<SecretVault>());
        return services;
    }
}
