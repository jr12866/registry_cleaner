using System.Text;
using RegistryCleaner.Core.Remediation;
using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Tests;

/// <summary>
/// The <c>.reg</c> reader — the other half of the backup's proof.
/// </summary>
/// <remarks>
/// The reader is what lets the verifier say "the file on disk still holds what the
/// manifest says". It is written as an independent parser rather than as a mirror of
/// the exporter, so that the check proves something about the file rather than about
/// the writer's own assumptions.
/// </remarks>
public sealed class RegFileReaderTests
{
    [Fact]
    public void AKeyAndItsValuesAreRead()
    {
        var keys = Parse(
            """
            Windows Registry Editor Version 5.00

            [HKEY_LOCAL_MACHINE\SOFTWARE\Contoso]
            "DisplayName"="Contoso Widget Suite"
            """);

        var key = Assert.Single(keys);
        Assert.Equal(@"HKEY_LOCAL_MACHINE\SOFTWARE\Contoso", key.KeyPath);

        var value = Assert.Single(key.Values);
        Assert.Equal("DisplayName", value.Name);
        Assert.Equal(RegistryValueKind.String, value.Kind);
        Assert.Equal("Contoso Widget Suite", value.AsText());
    }

    [Fact]
    public void TheDefaultValueIsReadAsAnEmptyName()
    {
        var keys = Parse(
            """
            [HKEY_LOCAL_MACHINE\SOFTWARE\Contoso]
            @="the default"
            """);

        var value = Assert.Single(Assert.Single(keys).Values);
        Assert.Equal(string.Empty, value.Name);
        Assert.Equal("the default", value.AsText());
    }

    [Fact]
    public void CommentsAndBlankLinesAreIgnored()
    {
        var keys = Parse(
            """
            ; a comment

            Windows Registry Editor Version 5.00

            [HKEY_LOCAL_MACHINE\SOFTWARE\Contoso]
            "Name"="value"
            """);

        Assert.Single(Assert.Single(keys).Values);
    }

    [Fact]
    public void EscapedCharactersAreReadBackUnescaped()
    {
        var keys = Parse(
            """
            [HKEY_LOCAL_MACHINE\SOFTWARE\Contoso]
            "Path"="C:\\Program Files\\Contoso"
            """);

        var value = Assert.Single(Assert.Single(keys).Values);
        Assert.Equal(@"C:\Program Files\Contoso", value.AsText());
    }

    [Fact]
    public void AValueContinuedOnTheNextLineIsReadAsOneValue()
    {
        // The Registry Editor breaks long binary values with a trailing backslash.
        var keys = Parse(
            """
            [HKEY_LOCAL_MACHINE\SOFTWARE\Contoso]
            "Blob"=hex:01,02,\
            03,04
            """);

        var value = Assert.Single(Assert.Single(keys).Values);
        Assert.Equal(RegistryValueKind.Binary, value.Kind);
        Assert.Equal(new byte[] { 0x01, 0x02, 0x03, 0x04 }, value.AsBytes());
    }

    [Fact]
    public void BinaryHexIsReadAsBytes()
    {
        var keys = Parse(
            """
            [HKEY_LOCAL_MACHINE\SOFTWARE\Contoso]
            "Blob"=hex:01,02,ff
            """);

        var value = Assert.Single(Assert.Single(keys).Values);
        Assert.Equal(RegistryValueKind.Binary, value.Kind);
        Assert.Equal(new byte[] { 0x01, 0x02, 0xFF }, value.AsBytes());
    }

    [Fact]
    public void AnExpandStringIsReadAsHex2()
    {
        var keys = Parse(
            """
            [HKEY_LOCAL_MACHINE\SOFTWARE\Contoso]
            "InstallLocation"=hex(2):25,00,50,00,72,00,6f,00,67,00,72,00,61,00,6d,00,46,00,69,00,6c,00,65,00,73,00,25,00,5c,00,43,00,6f,00,6e,00,74,00,6f,00,73,00,6f,00
            """);

        var value = Assert.Single(Assert.Single(keys).Values);
        Assert.Equal(RegistryValueKind.ExpandString, value.Kind);
        Assert.Equal(@"%ProgramFiles%\Contoso", value.AsText());
    }

    [Fact]
    public void AMultiStringIsReadAsAnOrderedList()
    {
        var keys = Parse(
            """
            [HKEY_LOCAL_MACHINE\SOFTWARE\Contoso]
            "List"=hex(7):41,00,00,00,42,00,00,00,00,00
            """);

        var value = Assert.Single(Assert.Single(keys).Values);
        Assert.Equal(RegistryValueKind.MultiString, value.Kind);
        Assert.Equal(new[] { "A", "B" }, value.AsMultiString());
    }

    [Fact]
    public void IntegersAreRead()
    {
        var keys = Parse(
            """
            [HKEY_LOCAL_MACHINE\SOFTWARE\Contoso]
            "Size"=dword:0000002a
            "Big"=qword:000000000000002a
            """);

        var values = Assert.Single(keys).Values;

        Assert.Equal(RegistryValueKind.DWord, values[0].Kind);
        Assert.Equal(42, values[0].AsNumber());
        Assert.Equal(RegistryValueKind.QWord, values[1].Kind);
        Assert.Equal(42, values[1].AsNumber());
    }

    [Fact]
    public void TheFormsTheRegistryEditorItselfWritesAreRead()
    {
        // A file exported by the Registry Editor holds a 64-bit integer as eight
        // hex bytes, and an expand-string with its terminator.
        var keys = Parse(
            """
            [HKEY_LOCAL_MACHINE\SOFTWARE\Contoso]
            "Big"=hex(b):cb,04,fb,71,1f,01,00,00
            "Expanded"=hex(2):25,00,53,00,79,00,73,00,74,00,65,00,6d,00,52,00,6f,00,6f,00,74,00,25,00,5c,00,53,00,79,00,73,00,74,00,65,00,6d,00,33,00,32,00,5c,00,63,00,6d,00,64,00,2e,00,65,00,78,00,65,00,00,00
            """);

        var values = Assert.Single(keys).Values;

        Assert.Equal(RegistryValueKind.QWord, values[0].Kind);
        Assert.Equal(1234567890123L, values[0].AsNumber());

        Assert.Equal(RegistryValueKind.ExpandString, values[1].Kind);
        Assert.Equal(@"%SystemRoot%\System32\cmd.exe", values[1].AsText());
    }

    [Fact]
    public void AnExpandStringKeepsNoTerminatorInItsText()
    {
        // The terminator is part of the stored bytes, not part of the value.
        var keys = Parse(
            """
            [HKEY_LOCAL_MACHINE\SOFTWARE\Contoso]
            "Expanded"=hex(2):41,00,42,00,00,00
            """);

        var value = Assert.Single(Assert.Single(keys).Values);
        Assert.Equal("AB", value.AsText());
    }

    [Fact]
    public void AValueWithNoDataIsReadAsUnrestorable()
    {
        var keys = Parse(
            """
            [HKEY_LOCAL_MACHINE\SOFTWARE\Contoso]
            "Empty"=-
            """);

        var value = Assert.Single(Assert.Single(keys).Values);
        Assert.Equal(RegistryValueKind.Unknown, value.Kind);
    }

    [Fact]
    public void SeveralKeysAreRead()
    {
        var keys = Parse(
            """
            [HKEY_LOCAL_MACHINE\SOFTWARE\Contoso]
            "A"="1"

            [HKEY_LOCAL_MACHINE\SOFTWARE\Contoso\Child]
            "B"="2"
            """);

        Assert.Equal(2, keys.Count);
        Assert.Equal(@"HKEY_LOCAL_MACHINE\SOFTWARE\Contoso", keys[0].KeyPath);
        Assert.Equal(@"HKEY_LOCAL_MACHINE\SOFTWARE\Contoso\Child", keys[1].KeyPath);
    }

    [Fact]
    public void AUtf16FileIsRead()
    {
        var text = "Windows Registry Editor Version 5.00\r\n\r\n" +
                   "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Contoso]\r\n" +
                   "\"Name\"=\"value\"\r\n";

        var bytes = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(text)).ToArray();

        var keys = RegFileReader.Parse(bytes);

        Assert.Equal("value", Assert.Single(Assert.Single(keys).Values).AsText());
    }

    [Fact]
    public void EverythingTheExporterWritesIsReadBackUnchanged()
    {
        // The round trip: what the exporter writes must come back identical.
        var original = new RegFileKey(
            @"HKEY_LOCAL_MACHINE\SOFTWARE\Contoso",
            [
                new RegFileValue("DisplayName", RegistryValueKind.String, @"Contoso ""the app"""),
                new RegFileValue("Path", RegistryValueKind.String, @"C:\Program Files\Contoso"),
                new RegFileValue(string.Empty, RegistryValueKind.String, "default"),
                new RegFileValue("Install", RegistryValueKind.ExpandString, @"%ProgramFiles%\Contoso"),
                new RegFileValue("List", RegistryValueKind.MultiString, new[] { "A", "B", "C" }),
                new RegFileValue("Blob", RegistryValueKind.Binary, new byte[] { 0x00, 0x01, 0xFE, 0xFF }),
                new RegFileValue("Size", RegistryValueKind.DWord, 42),
                new RegFileValue("Big", RegistryValueKind.QWord, 4242L),
            ]);

        var bytes = RegFileExporter.ToRegFileBytes([original]);
        var keys = RegFileReader.Parse(bytes);

        var read = Assert.Single(keys);

        Assert.Equal(original.KeyPath, read.KeyPath);
        Assert.Equal(original.Values.Count, read.Values.Count);

        for (var index = 0; index < original.Values.Count; index++)
        {
            var expected = original.Values[index];
            var actual = read.Values[index];

            Assert.Equal(expected.Name, actual.Name);
            Assert.Equal(expected.Kind, actual.Kind);

            switch (expected.Kind)
            {
                case RegistryValueKind.String:
                case RegistryValueKind.ExpandString:
                    Assert.Equal(expected.AsText(), actual.AsText());
                    break;

                case RegistryValueKind.MultiString:
                    Assert.Equal(expected.AsMultiString(), actual.AsMultiString());
                    break;

                case RegistryValueKind.Binary:
                    Assert.Equal(expected.AsBytes(), actual.AsBytes());
                    break;

                default:
                    Assert.Equal(expected.AsNumber(), actual.AsNumber());
                    break;
            }
        }
    }

    /// <summary>
    /// Parses registry export text.
    /// </summary>
    private static IReadOnlyList<RegFileKey> Parse(string text) =>
        RegFileReader.Parse(Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(text)).ToArray());
}
