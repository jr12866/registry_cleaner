using RegistryCleaner.Core.Findings;

namespace RegistryCleaner.Cli.Formatting;

/// <summary>
/// The short, human-facing labels used on the command line.
/// </summary>
public static class Labels
{
    /// <summary>
    /// The label for a risk tier, such as <c>S2</c>.
    /// </summary>
    public static string Tier(RiskTier tier) => tier switch
    {
        RiskTier.Safe => "S1",
        RiskTier.Low => "S2",
        RiskTier.Moderate => "S3",
        RiskTier.High => "S4",
        RiskTier.Critical => "S5",
        _ => "S?",
    };

    /// <summary>
    /// The label for a category, such as <c>Stale app registration</c>.
    /// </summary>
    public static string Category(FindingCategory category) => category switch
    {
        FindingCategory.StaleApplicationRegistration => "Stale app registration",
        FindingCategory.ComRegistration => "COM registration",
        FindingCategory.ShellIntegration => "Shell integration",
        FindingCategory.Startup => "Startup",
        FindingCategory.InstallerDatabase => "Installer database",
        FindingCategory.SystemResidue => "System residue",
        FindingCategory.DataSource => "Data source",
        FindingCategory.ShellHistory => "Shell history",
        FindingCategory.Clutter => "Clutter",
        _ => "Other",
    };

    /// <summary>
    /// Parses a tier name such as <c>safe</c> or <c>S2</c>.
    /// </summary>
    public static bool TryParseTier(string? text, out RiskTier tier)
    {
        tier = RiskTier.Safe;

        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        switch (text.Trim().ToLowerInvariant())
        {
            case "s1" or "safe":
                tier = RiskTier.Safe;
                return true;
            case "s2" or "low":
                tier = RiskTier.Low;
                return true;
            case "s3" or "moderate":
                tier = RiskTier.Moderate;
                return true;
            case "s4" or "high":
                tier = RiskTier.High;
                return true;
            case "s5" or "critical":
                tier = RiskTier.Critical;
                return true;
            default:
                return false;
        }
    }
}
