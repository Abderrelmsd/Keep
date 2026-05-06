using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Keep;

public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="ISecretVault"/> and <see cref="ISecretAdmin"/>. Requires Cipher (<c>AddCipher</c>) and Mesh
    /// (<c>AddMesh</c>); uses <see cref="InMemorySecretStore"/> unless an <see cref="ISecretStore"/> is registered first.
    /// </summary>
    public static IServiceCollection AddKeep(this IServiceCollection services, Action<KeepOptions>? configure = null)
    {
        var b = services.AddOptions<KeepOptions>();
        if (configure is not null) b.Configure(configure);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<ISecretStore, InMemorySecretStore>();
        services.TryAddSingleton<SecretVault>();
        services.TryAddSingleton<ISecretVault>(sp => sp.GetRequiredService<SecretVault>());
        services.TryAddSingleton<ISecretAdmin>(sp => sp.GetRequiredService<SecretVault>());
        return services;
    }
}
