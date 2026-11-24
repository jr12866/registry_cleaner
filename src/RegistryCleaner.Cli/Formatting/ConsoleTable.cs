namespace RegistryCleaner.Cli.Formatting;

/// <summary>
/// A fixed-width text table.
/// </summary>
/// <remarks>
/// The console output is meant to be read by a person and piped into a text file, so
/// the columns are padded rather than tab-separated.
/// </remarks>
public sealed class ConsoleTable
{
    private readonly List<string[]> _rows = [];
    private readonly int[] _widths;

    /// <summary>
    /// Creates a table with the given column headers.
    /// </summary>
    public ConsoleTable(params string[] headers)
    {
        Headers = headers;
        _widths = headers.Select(header => header.Length).ToArray();
    }

    /// <summary>The column headers.</summary>
    public IReadOnlyList<string> Headers { get; }

    /// <summary>The number of rows.</summary>
    public int RowCount => _rows.Count;

    /// <summary>
    /// Adds a row. Cells that are longer than the header widen the column.
    /// </summary>
    public void AddRow(params string[] cells)
    {
        var row = new string[Headers.Count];

        for (var i = 0; i < Headers.Count; i++)
        {
            var cell = i < cells.Length ? cells[i] : string.Empty;
            row[i] = cell;

            if (cell.Length > _widths[i])
            {
                _widths[i] = cell.Length;
            }
        }

        _rows.Add(row);
    }

    /// <summary>
    /// Writes the table.
    /// </summary>
    public void Write(TextWriter writer, string indent = "  ")
    {
        writer.WriteLine(indent + string.Join("  ", Headers.Select((header, i) => header.PadRight(_widths[i]))).TrimEnd());

        foreach (var row in _rows)
        {
            writer.WriteLine(indent + string.Join("  ", row.Select((cell, i) => cell.PadRight(_widths[i]))).TrimEnd());
        }
    }
}
