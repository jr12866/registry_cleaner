using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// Extracting a path from a command line.
/// </summary>
public class ExecutablePathTests
{
    [Fact]
    public void Extract_HandlesAQuotedPathWithArguments()
    {
        var path = ExecutablePath.Extract("\"C:\\Program Files\\Contoso\\unins000.exe\" /SILENT", out var isBareName);

        Assert.Equal(@"C:\Program Files\Contoso\unins000.exe", path);
        Assert.False(isBareName);
    }

    [Fact]
    public void Extract_HandlesAnUnquotedPathWithSpaces()
    {
        // The case that a naive split on the first space gets wrong.
        var path = ExecutablePath.Extract("C:\\Program Files\\Contoso\\unins000.exe /SILENT", out var isBareName);

        Assert.Equal(@"C:\Program Files\Contoso\unins000.exe", path);
        Assert.False(isBareName);
    }

    [Fact]
    public void Extract_HandlesAnUnquotedPathWithoutArguments()
    {
        var path = ExecutablePath.Extract(@"C:\Program Files\Contoso\unins000.exe", out var isBareName);

        Assert.Equal(@"C:\Program Files\Contoso\unins000.exe", path);
        Assert.False(isBareName);
    }

    [Fact]
    public void Extract_ReportsABareName()
    {
        var path = ExecutablePath.Extract("MsiExec.exe /I{12345678-1234-1234-1234-123456789012}", out var isBareName);

        Assert.Equal("MsiExec.exe", path);
        Assert.True(isBareName);
    }

    [Fact]
    public void Extract_FollowsRundll32ToItsLibrary()
    {
        var path = ExecutablePath.Extract("rundll32.exe \"C:\\Program Files\\Contoso\\thing.dll\",EntryPoint", out var isBareName);

        Assert.Equal(@"C:\Program Files\Contoso\thing.dll", path);
        Assert.False(isBareName);
    }

    [Fact]
    public void Extract_ReturnsNullForNothing()
    {
        Assert.Null(ExecutablePath.Extract(null, out _));
        Assert.Null(ExecutablePath.Extract("   ", out _));
    }

    [Fact]
    public void AsPath_KeepsSpacesAndStripsQuotes()
    {
        Assert.Equal(
            @"C:\Program Files\Contoso\contoso.exe",
            ExecutablePath.AsPath("\"C:\\Program Files\\Contoso\\contoso.exe\""));

        Assert.Equal(
            @"C:\Program Files\Contoso\contoso.exe",
            ExecutablePath.AsPath("C:\\Program Files\\Contoso\\contoso.exe"));
    }
}

/// <summary>
/// Expanding environment variables the way each registry view means them.
/// </summary>
public class ViewEnvironmentTests
{
    [Fact]
    public void Expand_UsesTheOrdinaryEnvironmentForThe64BitView()
    {
        var expanded = ViewEnvironment.Expand("%ProgramFiles%\\App", RegistryViewScope.Registry64);

        Assert.Equal(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) + "\\App", expanded);
    }

    [Fact]
    public void Expand_UsesThe32BitProgramFilesForThe32BitView()
    {
        var expanded = ViewEnvironment.Expand("%ProgramFiles%\\App", RegistryViewScope.Registry32);

        Assert.Equal(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) + "\\App", expanded);
    }

    [Fact]
    public void Expand_UsesThe32BitCommonFilesForThe32BitView()
    {
        var expanded = ViewEnvironment.Expand("%CommonProgramFiles%\\App", RegistryViewScope.Registry32);

        var expected = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            "Common Files",
            "App");

        Assert.Equal(expected, expanded);
    }

    [Fact]
    public void Expand_RewritesSystem32ForThe32BitView()
    {
        var expanded = ViewEnvironment.Expand("%SystemRoot%\\System32\\thing.dll", RegistryViewScope.Registry32);

        Assert.Contains("SysWOW64", expanded, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("System32", expanded, StringComparison.OrdinalIgnoreCase);
    }
}
