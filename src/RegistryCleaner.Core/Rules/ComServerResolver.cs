using RegistryCleaner.Core.Registry;

namespace RegistryCleaner.Core.Rules;

/// <summary>
/// The implementation behind a COM class registration.
/// </summary>
/// <param name="Path">The file that implements the class.</param>
/// <param name="Kind">
/// How the server was found — <c>InprocServer32</c>, <c>LocalServer32</c>, and so on.
/// The kind goes into the evidence string, because "the DLL is gone" and "the EXE that
/// was supposed to load it is gone" are different claims.
/// </param>
public sealed record ComServerReference(string Path, string Kind);

/// <summary>
/// Resolves the server behind a COM class registration.
/// </summary>
/// <remarks>
/// <para>
/// Every COM rule needs the same answer to the same question: given a class
/// registration, which file implements it? The chain is walked in the order Windows
/// uses it, and the rules that share it are not allowed to each grow their own
/// version — a second implementation of "which file is this class" is a second
/// opinion about what is safe to remove.
/// </para>
/// <para>
/// The chain is: <c>InprocServer32</c>, then <c>LocalServer32</c>, then a
/// <c>TreatAs</c> redirect, then a <c>ProgID</c> that names another class. A server
/// path that is a bare file name is not returned: the shell resolves those through
/// its own search path, so there is nothing on disk to probe, and reporting them as
/// missing is how a cleaner produces a false positive.
/// </para>
/// </remarks>
public static class ComServerResolver
{
    /// <summary>
    /// Resolves the server behind a class registration.
    /// </summary>
    /// <param name="context">The scan context.</param>
    /// <param name="clsidKey">The <c>CLSID\{…}</c> key to resolve.</param>
    /// <returns>The server, or <see langword="null"/> when none could be resolved.</returns>
    public static ComServerReference? Resolve(ScanContext context, RegistryLocation clsidKey)
    {
        var direct = ReadServerPath(context, clsidKey, "InprocServer32") ??
                     ReadServerPath(context, clsidKey, "LocalServer32");

        if (direct is not null)
        {
            return direct;
        }

        // TreatAs: this class stands in for another one.
        var treatAs = RuleSupport.GetText(context, clsidKey, "TreatAs");
        if (treatAs is not null && Guid.TryParse(treatAs, out var treatAsGuid))
        {
            var treatAsKey = new RegistryLocation(
                clsidKey.Hive,
                $@"CLSID\{treatAsGuid:B}",
                null,
                clsidKey.View);

            var redirected = ReadServerPath(context, treatAsKey, "InprocServer32") ??
                             ReadServerPath(context, treatAsKey, "LocalServer32");

            if (redirected is not null)
            {
                return redirected with { Kind = $"TreatAs target {redirected.Kind}" };
            }
        }

        // ProgID: this class is known under a name that points back at a class.
        foreach (var valueName in new[] { "ProgID", "VersionIndependentProgID" })
        {
            var progId = RuleSupport.GetText(context, clsidKey, valueName);
            if (progId is null)
            {
                continue;
            }

            var clsid = context.References.GetClsidForProgId(progId);
            if (clsid is null || !Guid.TryParse(clsid, out var parsed))
            {
                continue;
            }

            var progIdKey = new RegistryLocation(
                clsidKey.Hive,
                $@"CLSID\{parsed:B}",
                null,
                clsidKey.View);

            var viaProgId = ReadServerPath(context, progIdKey, "InprocServer32") ??
                            ReadServerPath(context, progIdKey, "LocalServer32");

            if (viaProgId is not null)
            {
                return viaProgId with { Kind = $"{valueName} target {viaProgId.Kind}" };
            }
        }

        return null;
    }

    /// <summary>
    /// Reads the default value of a server subkey.
    /// </summary>
    private static ComServerReference? ReadServerPath(
        ScanContext context,
        RegistryLocation clsidKey,
        string serverKeyName)
    {
        var serverKey = clsidKey with { KeyPath = $"{clsidKey.KeyPath}\\{serverKeyName}" };

        var value = context.Reader.GetValue(serverKey.WithValue(string.Empty));
        if (value is null)
        {
            return null;
        }

        // Server paths are often quoted, and sometimes carry arguments.
        var path = ExecutablePath.Extract(value.Value.AsString(), out var isBareName);

        if (path is null || isBareName)
        {
            // A bare name is not a file path: the system resolves it through its own
            // search path, so there is nothing on disk to probe and nothing to report.
            return null;
        }

        return new ComServerReference(path, serverKeyName);
    }
}
