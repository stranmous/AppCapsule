namespace AppCapsule.Windows.Tests;

public sealed class WindowsSmokeTests
{
    [Fact]
    public void WindowsScaffold_BuildsAndExecutesUnderMtp()
    {
        Assert.Equal("AppCapsule.Windows", typeof(AppCapsule.Windows.WindowsAssemblyMarker).Assembly.GetName().Name);
    }
}
