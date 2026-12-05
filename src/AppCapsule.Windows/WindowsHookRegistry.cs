using System.Collections.ObjectModel;
using AppCapsule.Core.Hooks;
using AppCapsule.Windows.Hooks;

namespace AppCapsule.Windows;

/// <summary>
/// Registers all built-in Windows <see cref="ICustomAdapterHook"/> implementations keyed by <c>hookId</c>.
/// </summary>
public static class WindowsHookRegistry
{
    /// <summary>
    /// Creates the default read-only dictionary mapping all 8 supported Windows <c>hookId</c> values
    /// to their <see cref="ICustomAdapterHook"/> implementations.
    /// </summary>
    public static IReadOnlyDictionary<string, ICustomAdapterHook> CreateDefault()
    {
        ICustomAdapterHook[] hooks =
        [
            new VsCodeExtensionsHook(),
            new WindowsFontsHook(),
            new WindowsEnvPathHook(),
            new WindowsScheduledTasksHook(),
            new SshFingerprintHook(),
            new DevPackagesInventoryHook(),
            new WifiProfilesOfflineHook(),
            new BrowserBookmarksOfflineHook()
        ];

        var map = new Dictionary<string, ICustomAdapterHook>(hooks.Length, StringComparer.Ordinal);
        foreach (var hook in hooks)
        {
            map[hook.HookId] = hook;
        }

        return new ReadOnlyDictionary<string, ICustomAdapterHook>(map);
    }
}
