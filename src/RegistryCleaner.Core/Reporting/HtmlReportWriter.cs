using System.Text;
using RegistryCleaner.Core.Analysis;
using RegistryCleaner.Core.Findings;

namespace RegistryCleaner.Core.Reporting;

/// <summary>
/// Writes a scan result as a self-contained HTML report.
/// </summary>
/// <remarks>
/// <para>
/// The report is one file with no external references — no stylesheet, no script, no
/// image. It has to open from a download folder on a machine with no network, and it
/// has to keep working years from now, when the tool it came from may be gone.
/// </para>
/// <para>
/// The report is informational. It says what was found and why, and it says plainly
/// that nothing was changed, because a report that looks like a receipt would be
/// misleading (<c>docs/PLAN.md</c> §8).
/// </para>
/// </remarks>
public static class HtmlReportWriter
{
    /// <summary>
    /// Renders a scan result as an HTML document.
    /// </summary>
    public static string ToHtml(ScanResult result)
    {
        var html = new StringBuilder();

        html.AppendLine("<!DOCTYPE html>");
        html.AppendLine("<html lang=\"en\">");
        html.AppendLine("<head>");
        html.AppendLine("<meta charset=\"utf-8\">");
        html.AppendLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        html.AppendLine("<title>Registry Cleaner — scan report</title>");
        html.AppendLine("<style>");
        html.AppendLine(Styles);
        html.AppendLine("</style>");
        html.AppendLine("</head>");
        html.AppendLine("<body>");
        html.AppendLine("<main>");

        WriteHeader(html, result);
        WriteSummary(html, result);
        WriteFindings(html, result);
        WriteFooter(html);

        html.AppendLine("</main>");
        html.AppendLine("</body>");
        html.AppendLine("</html>");

        return html.ToString();
    }

    /// <summary>
    /// Writes a scan result as an HTML document.
    /// </summary>
    public static void Write(ScanResult result, TextWriter writer)
    {
        writer.Write(ToHtml(result));
    }

    /// <summary>
    /// Writes the report header.
    /// </summary>
    private static void WriteHeader(StringBuilder html, ScanResult result)
    {
        html.AppendLine("<header>");
        html.AppendLine("<h1>Registry Cleaner — scan report</h1>");
        html.AppendLine("<p class=\"lede\">Every entry below was found by a rule that had to state a concrete, " +
                        "verifiable fact before it reported anything. Nothing on this machine was changed.</p>");
        html.AppendLine("<dl class=\"meta\">");
        AppendMeta(html, "Machine", Environment.MachineName);
        AppendMeta(html, "User", Environment.UserName);
        AppendMeta(html, "Scan started", result.StartedAt.ToString("yyyy-MM-dd HH:mm:ss zzz"));
        AppendMeta(html, "Scan duration", $"{result.Duration.TotalSeconds:F1} s");
        AppendMeta(html, "Rules run", result.RulesRun.ToString());
        AppendMeta(html, "Registry views scanned", result.RegistryViewsScanned.ToString());
        AppendMeta(html, "GUID references indexed", result.ReferencesIndexed.ToString());
        html.AppendLine("</dl>");
        html.AppendLine("</header>");
    }

    /// <summary>
    /// Writes one metadata row.
    /// </summary>
    private static void AppendMeta(StringBuilder html, string term, string value)
    {
        html.AppendLine($"<div><dt>{Escape(term)}</dt><dd>{Escape(value)}</dd></div>");
    }

    /// <summary>
    /// Writes the counts by risk tier and by category.
    /// </summary>
    private static void WriteSummary(StringBuilder html, ScanResult result)
    {
        html.AppendLine("<section class=\"summary\">");
        html.AppendLine("<h2>Summary</h2>");

        html.AppendLine("<div class=\"tiers\">");

        foreach (var tier in new[]
                 {
                     RiskTier.Safe, RiskTier.Low, RiskTier.Moderate, RiskTier.High, RiskTier.Critical,
                 })
        {
            var count = result.Findings.Count(finding => finding.Risk == tier);
            var label = TierLabel(tier);

            html.AppendLine(
                $"<div class=\"tier tier-{TierCssClass(tier)}\"><span class=\"tier-name\">{Escape(label)}</span>" +
                $"<span class=\"tier-count\">{count}</span><span class=\"tier-meaning\">{Escape(TierMeaning(tier))}</span></div>");
        }

        html.AppendLine("</div>");

        var byCategory = result.Findings
            .GroupBy(finding => finding.Category)
            .OrderByDescending(group => group.Count())
            .ThenBy(group => group.Key.ToString(), StringComparer.Ordinal);

        if (byCategory.Any())
        {
            html.AppendLine("<table class=\"counts\">");
            html.AppendLine("<thead><tr><th>Category</th><th>Findings</th></tr></thead>");
            html.AppendLine("<tbody>");

            foreach (var group in byCategory)
            {
                html.AppendLine($"<tr><td>{Escape(group.Key.ToString())}</td><td>{group.Count()}</td></tr>");
            }

            html.AppendLine("</tbody></table>");
        }

        html.AppendLine($"<p class=\"note\">Estimated registry bytes represented by these findings: " +
                        $"{Escape(FormatBytes(result.EstimatedBytes))}. This is registry data, not disk space — " +
                        "removing registry entries does not free disk space in any meaningful amount.</p>");

        html.AppendLine("</section>");
    }

    /// <summary>
    /// Writes the findings, grouped by risk tier.
    /// </summary>
    private static void WriteFindings(StringBuilder html, ScanResult result)
    {
        html.AppendLine("<section class=\"findings\">");
        html.AppendLine("<h2>Findings</h2>");

        if (result.Findings.Count == 0)
        {
            html.AppendLine("<p class=\"note\">No findings. Nothing stale was detected in the scanned scope.</p>");
            html.AppendLine("</section>");
            return;
        }

        foreach (var tier in new[]
                 {
                     RiskTier.Safe, RiskTier.Low, RiskTier.Moderate, RiskTier.High, RiskTier.Critical,
                 })
        {
            var tierFindings = result.Findings.Where(finding => finding.Risk == tier).ToArray();

            if (tierFindings.Length == 0)
            {
                continue;
            }

            html.AppendLine($"<h3 class=\"tier-heading tier-{TierCssClass(tier)}\">{Escape(TierLabel(tier))} — " +
                            $"{tierFindings.Length} finding{(tierFindings.Length == 1 ? string.Empty : "s")} " +
                            $"(removal friction: {Escape(TierFriction(tier))})</h3>");

            html.AppendLine("<table class=\"findings-table\">");
            html.AppendLine("<thead><tr><th>ID</th><th>Conf.</th><th>Rule</th><th>Category</th><th>Summary</th></tr></thead>");
            html.AppendLine("<tbody>");

            foreach (var finding in tierFindings)
            {
                html.AppendLine("<tr>");
                html.AppendLine($"<td class=\"mono\">{Escape(finding.Id)}</td>");
                html.AppendLine($"<td class=\"mono\">{finding.Confidence}%</td>");
                html.AppendLine($"<td class=\"mono\">{Escape(finding.RuleId)}</td>");
                html.AppendLine($"<td>{Escape(finding.Category.ToString())}</td>");
                html.AppendLine("<td>");
                html.AppendLine($"<details><summary>{Escape(finding.Summary)}</summary>");
                html.AppendLine($"<div class=\"detail\"><p>{Escape(finding.Explanation)}</p>");
                html.AppendLine($"<p class=\"label\">Evidence</p><pre>{Escape(finding.Evidence)}</pre>");
                html.AppendLine($"<p class=\"label\">Location</p><pre>{Escape(finding.Location.DisplayPath)}</pre>");

                if (finding.SoftwareName is not null)
                {
                    html.AppendLine($"<p class=\"label\">Software</p><p>{Escape(finding.SoftwareName)}</p>");
                }

                html.AppendLine(
                    $"<p class=\"label\">Selectable</p><p>{(finding.Selectable ? "Yes" : "No — reported for awareness only")}</p>");
                html.AppendLine("</div></details>");
                html.AppendLine("</td>");
                html.AppendLine("</tr>");
            }

            html.AppendLine("</tbody></table>");
        }

        html.AppendLine("</section>");
    }

    /// <summary>
    /// Writes the footer.
    /// </summary>
    private static void WriteFooter(StringBuilder html)
    {
        html.AppendLine("<footer>");
        html.AppendLine("<p>This report is informational. The scan is read-only: it opened registry keys and probed " +
                        "file paths, and it did not write to either.</p>");
        html.AppendLine("<p>To act on these findings, review them and select what you want removed. Every removal is " +
                        "backed by a verified backup that can be restored, and nothing is removed without an explicit " +
                        "confirmation.</p>");
        html.AppendLine("</footer>");
    }

    /// <summary>
    /// The tier label, such as <c>S2 — Low</c>.
    /// </summary>
    private static string TierLabel(RiskTier tier) => tier switch
    {
        RiskTier.Safe => "S1 — Safe",
        RiskTier.Low => "S2 — Low",
        RiskTier.Moderate => "S3 — Moderate",
        RiskTier.High => "S4 — High",
        RiskTier.Critical => "S5 — Critical (not removable)",
        _ => "S?",
    };

    /// <summary>
    /// What the tier means in one line.
    /// </summary>
    private static string TierMeaning(RiskTier tier) => tier switch
    {
        RiskTier.Safe => "Removing it cannot plausibly affect running software.",
        RiskTier.Low => "Administrative residue of a program that is no longer installed.",
        RiskTier.Moderate => "Could affect an application that is still installed.",
        RiskTier.High => "Could affect system, driver or shell behavior.",
        RiskTier.Critical => "Reported for awareness only — never offered for removal.",
        _ => string.Empty,
    };

    /// <summary>
    /// What the user has to do to remove a finding in this tier.
    /// </summary>
    private static string TierFriction(RiskTier tier) => tier switch
    {
        RiskTier.Safe => "single confirmation",
        RiskTier.Low => "single confirmation",
        RiskTier.Moderate => "confirmation plus an acknowledgement",
        RiskTier.High => "confirmation plus a typed phrase",
        RiskTier.Critical => "not removable",
        _ => string.Empty,
    };

    /// <summary>
    /// The CSS class for a tier.
    /// </summary>
    private static string TierCssClass(RiskTier tier) => tier switch
    {
        RiskTier.Safe => "s1",
        RiskTier.Low => "s2",
        RiskTier.Moderate => "s3",
        RiskTier.High => "s4",
        RiskTier.Critical => "s5",
        _ => "s?",
    };

    /// <summary>
    /// Formats a byte count.
    /// </summary>
    private static string FormatBytes(long bytes)
    {
        if (bytes <= 0)
        {
            return "0 KB";
        }

        if (bytes < 1024)
        {
            return $"{bytes} B";
        }

        if (bytes < 1024 * 1024)
        {
            return $"{bytes / 1024} KB";
        }

        return $"{bytes / (1024 * 1024)} MB";
    }

    /// <summary>
    /// Escapes text for inclusion in HTML.
    /// </summary>
    /// <remarks>
    /// Evidence strings contain registry paths, quotes and ampersands; an unescaped
    /// ampersand or a stray <c>&lt;</c> in a path would break the document, and a
    /// value that happened to contain markup would end up as markup.
    /// </remarks>
    private static string Escape(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        return text
            .Replace("&", "&amp;", StringComparison.Ordinal)
            .Replace("<", "&lt;", StringComparison.Ordinal)
            .Replace(">", "&gt;", StringComparison.Ordinal)
            .Replace("\"", "&quot;", StringComparison.Ordinal)
            .Replace("'", "&#39;", StringComparison.Ordinal);
    }

    /// <summary>
    /// The stylesheet, inlined into the document.
    /// </summary>
    /// <remarks>
    /// The palette is defined twice: once for a light background and once for a dark
    /// one, selected by the reader's system setting. The tier accents are chosen to
    /// stay legible in both, and every tier is also labelled in words — the badge
    /// colour is never the only thing that carries the meaning.
    /// </remarks>
    private const string Styles = """
        :root {
          color-scheme: light dark;
          --bg: #ffffff;
          --fg: #16181d;
          --muted: #5b6270;
          --line: #d9dde5;
          --panel: #f6f7f9;
          --s1: #2e7d32;
          --s2: #1565c0;
          --s3: #b26a00;
          --s4: #c62828;
          --s5: #6a4c93;
        }
        @media (prefers-color-scheme: dark) {
          :root {
            --bg: #14161a;
            --fg: #e6e8ec;
            --muted: #9aa3b2;
            --line: #2b2f36;
            --panel: #1b1e24;
            --s1: #66bb6a;
            --s2: #64b5f6;
            --s3: #ffb74d;
            --s4: #ef5350;
            --s5: #b39ddb;
          }
        }
        * { box-sizing: border-box; }
        body {
          margin: 0;
          padding: 2rem 1.25rem 4rem;
          background: var(--bg);
          color: var(--fg);
          font: 16px/1.55 "Segoe UI", system-ui, -apple-system, sans-serif;
        }
        main { max-width: 70rem; margin: 0 auto; }
        h1 { font-size: 1.6rem; margin: 0 0 .5rem; }
        h2 { font-size: 1.25rem; margin: 2.25rem 0 .75rem; }
        h3 { font-size: 1rem; margin: 1.75rem 0 .5rem; }
        .lede { color: var(--muted); margin: 0 0 1.25rem; max-width: 60ch; }
        .meta { display: flex; flex-wrap: wrap; gap: .35rem 1.75rem; margin: 0; }
        .meta > div { min-width: 11rem; }
        .meta dt { color: var(--muted); font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; }
        .meta dd { margin: 0 0 .5rem; }
        .tiers { display: flex; flex-wrap: wrap; gap: .75rem; margin-bottom: 1rem; }
        .tier {
          flex: 1 1 12rem;
          border: 1px solid var(--line);
          border-left: 4px solid var(--muted);
          border-radius: .4rem;
          padding: .6rem .75rem;
          background: var(--panel);
        }
        .tier-name { display: block; font-weight: 600; }
        .tier-count { display: block; font-size: 1.6rem; line-height: 1.2; }
        .tier-meaning { display: block; color: var(--muted); font-size: .8rem; }
        .tier-s1 { border-left-color: var(--s1); }
        .tier-s2 { border-left-color: var(--s2); }
        .tier-s3 { border-left-color: var(--s3); }
        .tier-s4 { border-left-color: var(--s4); }
        .tier-s5 { border-left-color: var(--s5); }
        table { width: 100%; border-collapse: collapse; margin-bottom: 1rem; }
        th, td { text-align: left; padding: .4rem .5rem; border-bottom: 1px solid var(--line); vertical-align: top; }
        th { font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }
        .mono { font-family: Consolas, "Cascadia Mono", monospace; white-space: nowrap; }
        .counts { max-width: 30rem; }
        details summary { cursor: pointer; }
        .detail { padding: .5rem 0 .25rem; }
        .detail p { margin: .35rem 0; max-width: 75ch; }
        .label { color: var(--muted); font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; margin: .75rem 0 .15rem; }
        pre {
          font-family: Consolas, "Cascadia Mono", monospace;
          font-size: .85rem;
          background: var(--panel);
          border: 1px solid var(--line);
          border-radius: .3rem;
          padding: .5rem .6rem;
          margin: 0;
          white-space: pre-wrap;
          word-break: break-all;
        }
        .note { color: var(--muted); max-width: 75ch; }
        footer { margin-top: 3rem; padding-top: 1rem; border-top: 1px solid var(--line); color: var(--muted); }
        footer p { max-width: 75ch; }
        """;
}
