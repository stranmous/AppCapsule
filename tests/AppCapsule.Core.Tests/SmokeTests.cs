namespace AppCapsule.Core.Tests;

public sealed class SmokeTests
{
    [Fact]
    public void SolutionScaffold_BuildsAndExecutesUnderMtp()
    {
        Assert.Equal("AppCapsule.Core", typeof(AppCapsule.Core.CoreAssemblyMarker).Assembly.GetName().Name);
    }
}
