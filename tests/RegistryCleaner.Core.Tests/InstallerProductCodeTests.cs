using RegistryCleaner.Core.Analysis;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The squished product code the Windows Installer uses for its key names.
/// </summary>
/// <remarks>
/// The expected values were taken from the live registry: the product code
/// <c>{90160000-008C-0000-1000-0000000FF1CE}</c> is stored under
/// <c>HKLM\SOFTWARE\Classes\Installer\Products\00006109C80000000100000000F01FEC</c>,
/// and that product's own <c>InstallProperties\UninstallString</c> names
/// <c>MsiExec.exe /X{90160000-008C-0000-1000-0000000FF1CE}</c>.
/// </remarks>
public class InstallerProductCodeTests
{
    [Fact]
    public void Squish_ProducesTheInstallerKeyName()
    {
        var productCode = Guid.Parse("90160000-008C-0000-1000-0000000FF1CE");

        var squished = InstallerProductCode.Squish(productCode);

        Assert.Equal("00006109C80000000100000000F01FEC", squished);
    }

    [Fact]
    public void Unsquish_ReversesSquish()
    {
        var productCode = Guid.Parse("90160000-008C-0000-1000-0000000FF1CE");

        var squished = InstallerProductCode.Squish(productCode);

        Assert.Equal(productCode, InstallerProductCode.Unsquish(squished));
    }

    [Fact]
    public void TrySquish_AcceptsBothBracedAndBareForms()
    {
        Assert.True(InstallerProductCode.TrySquish("{90160000-008C-0000-1000-0000000FF1CE}", out var braced));
        Assert.Equal("00006109C80000000100000000F01FEC", braced);

        Assert.True(InstallerProductCode.TrySquish("90160000-008C-0000-1000-0000000FF1CE", out var bare));
        Assert.Equal("00006109C80000000100000000F01FEC", bare);
    }

    [Fact]
    public void TrySquish_RejectsSomethingThatIsNotAGuid()
    {
        Assert.False(InstallerProductCode.TrySquish("Contoso Widget Suite", out _));
        Assert.False(InstallerProductCode.TrySquish(null, out _));
        Assert.False(InstallerProductCode.TrySquish(string.Empty, out _));
    }
}
