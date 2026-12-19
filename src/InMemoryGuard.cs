using Microsoft.Extensions.Hosting;

namespace Keep;

internal static class InMemoryGuard
{
    /// <summary>
    /// Refuses the in-memory secret store when the app runs in a host whose environment is not Development, unless explicitly allowed.
    /// Without a host (plain tests, tools) the environment is unknown and nothing is refused.
    /// </summary>
    public static void Check(IServiceProvider services, bool allowed)
    {
        var environment = services.GetService(typeof(IHostEnvironment)) as IHostEnvironment;
        if (allowed || environment is null || environment.IsDevelopment()) return;
        throw new InvalidOperationException(
            "Keep is using its in-memory secret store, which loses every secret when the app restarts, and the environment is not Development. Register your own ISecretStore before AddKeep (Keep.Testing has the contract tests it must pass), or set KeepOptions.AllowInMemoryStore to true to accept this.");
    }
}
