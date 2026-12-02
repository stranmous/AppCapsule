namespace AppCapsule.Cli;

/// <summary>
/// Process exit codes returned by <c>capsule.exe</c>.
/// </summary>
public static class ExitCodes
{
    public const int Success = 0;
    public const int Error = 1;
    public const int ValidationFailed = 2;
    public const int ElevationRequired = 5;
}
