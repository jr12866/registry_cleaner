using System.Text;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The <c>.reg</c> file — the part of a backup a user can restore with the Registry
/// Editor, without this tool.
/// </summary>
/// <remarks>
/// The format has a few sharp edges: the file has to be UTF-16 little-endian with a
/// byte-order mark, an expand-string has to be written as <c>hex(2)</c> and a
/// multi-string as <c>hex(7)</c>, and the default value has to be written as
/// <c>@</c>. Each of those is tested here, because each of them fails silently: the
/// file still parses, it just does not restore what it claims to.
/// </remarks>
public sealed class RegFileExporterTests
{
    [Fact]
    public void TheFileStartsWithTheHeaderTheRegistryEditorExpects()
    {
        var text = RegFileExporter.ToRegFile([]);

        Assert.StartsWith("Windows Registry Editor Version 5.00", text, StringComparison.Ordinal);
    }

    [Fact]
    public void TheFileIsUtf16LittleEndianWithAByteOrderMark()
    {
        var bytes = RegFileExporter.ToRegFileBytes([]);

        Assert.Equal(0xFF, bytes[0]);
        Assert.Equal(0xFE, bytes[1]);
        Assert.StartsWith(
            "Windows Registry Editor Version 5.00",
            Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2),
            StringComparison.Ordinal);
    }

    [Fact]
    public void AStringValueIsWrittenAsText()
    {
        var text = RegFileExporter.FormatValue(
            new RegFileValue("DisplayName", RegistryValueKind.String, "Contoso Widget Suite"));

        Assert.Equal("\"DisplayName\"=\"Contoso Widget Suite\"", text);
    }

    [Fact]
    public void TheDefaultValueIsWrittenAsAnAtSign()
    {
        var text = RegFileExporter.FormatValue(
            new RegFileValue(string.Empty, RegistryValueKind.String, "the default"));

        Assert.Equal("@=\"the default\"", text);
    }

    [Fact]
    public void BackslashesAndQuotesInAValueAreEscaped()
    {
        var text = RegFileExporter.FormatValue(
            new RegFileValue("Path", RegistryValueKind.String, @"C:\Program Files\Contoso ""the app"""));

        Assert.Equal("\"Path\"=\"C:\\\\Program Files\\\\Contoso \\\"the app\\\"\"", text);
    }

    [Fact]
    public void ABackslashInAValueNameIsEscaped()
    {
        var text = RegFileExporter.FormatValue(
            new RegFileValue(@"Odd\Name", RegistryValueKind.String, "x"));

        Assert.Equal("\"Odd\\\\Name\"=\"x\"", text);
    }

    [Fact]
    public void AnExpandStringIsWrittenAsHex2()
    {
        // hex(2) is UTF-16 little-endian, unexpanded, terminated — the same bytes the
        // Registry Editor writes.
        var text = RegFileExporter.FormatValue(
            new RegFileValue("InstallLocation", RegistryValueKind.ExpandString, @"%ProgramFiles%\Contoso"));

        Assert.Equal("\"InstallLocation\"=hex(2):25,00,50,00,72,00,6f,00,67,00,72,00,61,00,6d,00,46,00,69,00,6c,00,65,00,73,00,25,00,5c,00,43,00,6f,00,6e,00,74,00,6f,00,73,00,6f,00,00,00", text);
    }

    [Fact]
    public void AMultiStringIsWrittenAsHex7()
    {
        // hex(7) is UTF-16 little-endian, each entry terminated, the list terminated.
        var text = RegFileExporter.FormatValue(
            new RegFileValue("List", RegistryValueKind.MultiString, new[] { "A", "B" }));

        Assert.Equal("\"List\"=hex(7):41,00,00,00,42,00,00,00,00,00", text);
    }

    [Fact]
    public void BinaryDataIsWrittenAsHex()
    {
        var text = RegFileExporter.FormatValue(
            new RegFileValue("Blob", RegistryValueKind.Binary, new byte[] { 0x01, 0x02, 0xFF }));

        Assert.Equal("\"Blob\"=hex:01,02,ff", text);
    }

    [Fact]
    public void A32BitIntegerIsWrittenAsADword()
    {
        var text = RegFileExporter.FormatValue(
            new RegFileValue("Size", RegistryValueKind.DWord, 42));

        Assert.Equal("\"Size\"=dword:0000002a", text);
    }

    [Fact]
    public void A64BitIntegerIsWrittenAsEightHexBytes()
    {
        // hex(b) with eight bytes is the only form the Registry Editor imports as a
        // 64-bit integer. The qword: form looks right and is silently dropped.
        var text = RegFileExporter.FormatValue(
            new RegFileValue("Big", RegistryValueKind.QWord, 42L));

        Assert.Equal("\"Big\"=hex(b):2a,00,00,00,00,00,00,00", text);
    }

    [Fact]
    public void ATwoWordAndAnEightWordBinaryValueAreStillWrittenAsBinary()
    {
        // hex: means binary whatever the length; hex(b) with four or eight bytes
        // would be read back as a number.
        Assert.Equal(
            "\"Blob\"=hex:01,02,03,04",
            RegFileExporter.FormatValue(new RegFileValue("Blob", RegistryValueKind.Binary, new byte[] { 1, 2, 3, 4 })));

        Assert.Equal(
            "\"Blob\"=hex:01,02,03,04,05,06,07,08",
            RegFileExporter.FormatValue(
                new RegFileValue("Blob", RegistryValueKind.Binary, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 })));
    }

    [Fact]
    public void AKeyAndItsValuesAreWrittenAsASection()
    {
        var text = RegFileExporter.ToRegFile(
        [
            new RegFileKey(
                @"HKEY_LOCAL_MACHINE\SOFTWARE\Contoso",
                [
                    new RegFileValue("DisplayName", RegistryValueKind.String, "Contoso"),
                    new RegFileValue(string.Empty, RegistryValueKind.String, "default"),
                ]),
        ]);

        Assert.Contains("[HKEY_LOCAL_MACHINE\\SOFTWARE\\Contoso]", text, StringComparison.Ordinal);
        Assert.Contains("\"DisplayName\"=\"Contoso\"", text, StringComparison.Ordinal);
        Assert.Contains("@=\"default\"", text, StringComparison.Ordinal);
    }
}
