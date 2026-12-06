using Win32Registry = Microsoft.Win32.Registry;

namespace AppCapsule.Windows.Sandbox;

/// <summary>
/// Result of checking whether Windows Sandbox (<c>WindowsSandbox.exe</c>) is supported and enabled on this host.
/// </summary>
public sealed record SandboxAvailabilityStatus(
    bool IsAvailable,
    string? ExecutablePath,
    string? EditionId,
    string? UnavailableReason);

/// <summary>
/// Checks host edition and <c>WindowsSandbox.exe</c> availability (Spec §8.8).
/// </summary>
public static class WindowsSandboxAvailability
{
    public static SandboxAvailabilityStatus CheckHost()
    {
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var exePath = string.IsNullOrWhiteSpace(winDir)
            ? @"C:\Windows\System32\WindowsSandbox.exe"
            : Path.Combine(winDir, "System32", "WindowsSandbox.exe");

        string? editionId = null;
        try
        {
            using var key = Win32Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", writable: false);
            editionId = key?.GetValue("EditionID") as string;
        }
        catch
        {
            // Ignore unreadable edition key and evaluate exe presence cleanly.
        }

        return Evaluate(File.Exists(exePath), exePath, editionId);
    }

    public static SandboxAvailabilityStatus Evaluate(bool executableExists, string? executablePath, string? editionId)
    {
        var trimmedEdition = string.IsNullOrWhiteSpace(editionId) ? null : editionId.Trim();
        var isHomeEdition = trimmedEdition is not null &&
            (trimmedEdition.StartsWith("Core", StringComparison.OrdinalIgnoreCase) ||
             trimmedEdition.Contains("Home", StringComparison.OrdinalIgnoreCase));

        if (!executableExists)
        {
            var reason = isHomeEdition
                ? $"Windows Sandbox requires Windows Pro, Enterprise, or Education (detected edition '{trimmedEdition}'). Windows Home does not include Containers-DisposableClientVM."
                : "Windows Sandbox (WindowsSandbox.exe) is not enabled on this machine. Enable it from an elevated PowerShell prompt via: Enable-WindowsOptionalFeature -FeatureName \"Containers-DisposableClientVM\" -All -Online";

            return new SandboxAvailabilityStatus(false, executablePath, trimmedEdition, reason);
        }

        return new SandboxAvailabilityStatus(true, executablePath, trimmedEdition, null);
    }
}
