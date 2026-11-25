using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Registry;
using RegistryCleaner.Core.Rules;
using RegistryCleaner.TestHarness;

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
    public void Extract_ReportsABareNameWhenTheExecutableHasNoExtension()
    {
        // "msiexec /x{…}" names a bare executable. Treating the whole line as a
        // path turns a live registration into a missing file — the path has no
        // directory part, and the arguments are not part of it.
        var path = ExecutablePath.Extract("msiexec /x{04ca054c-2f40-44b0-8610-8d51ec9444fe}", out var isBareName);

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

/// <summary>
/// Probing a path that a registry value points at.
/// </summary>
public class RuleSupportProbeTests
{
    [Fact]
    public void Probe_FindsAFileThatThe32BitRewriteMisses()
    {
        // A path read from the 32-bit view may name the real System32 — a 64-bit
        // printer driver lives there, under a directory that says "x64". The
        // 32-bit rewrite points at SysWOW64 instead, and the file is only there.
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var path = Path.Combine(windows, "System32", "kernel32.dll");

        var probe = new FakeFileSystemProbe().WithExisting(path);
        var context = new ScanContext(new FakeRegistryReader(), ReferenceIndex.Empty, probe);

        var outcome = RuleSupport.Probe(context, path, RegistryViewScope.Registry32);

        Assert.Equal(FileProbeResult.Exists, outcome.Result);
    }

    [Fact]
    public void Probe_ReportsAMissingPathAsMissing()
    {
        var path = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "System32",
            "not-a-real-file.dll");

        var probe = new FakeFileSystemProbe();
        var context = new ScanContext(new FakeRegistryReader(), ReferenceIndex.Empty, probe);

        var outcome = RuleSupport.Probe(context, path, RegistryViewScope.Registry32);

        Assert.Equal(FileProbeResult.Missing, outcome.Result);
    }
}
