using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;

namespace RegistryCleaner.Gui.Models;

/// <summary>
/// The collection the findings table is bound to.
/// </summary>
/// <remarks>
/// <para>
/// The usual <see cref="ObservableCollection{T}"/> raises one change notification per
/// item added. Filling a table with a few hundred findings that way means a few
/// hundred layout passes, and the table spends its first seconds catching up.
/// </para>
/// <para>
/// This one can be replaced in a single step, which is one layout pass and one
/// refresh — the table appears at once, the way it should.
/// </para>
/// </remarks>
internal sealed class RowCollection : ObservableCollection<FindingRow>
{
    /// <summary>
    /// Replaces everything in the collection with the given rows.
    /// </summary>
    /// <param name="rows">The rows the collection should hold.</param>
    public void ReplaceAll(IEnumerable<FindingRow> rows)
    {
        CheckReentrancy();

        Items.Clear();

        foreach (var row in rows)
        {
            Items.Add(row);
        }

        OnPropertyChanged(new PropertyChangedEventArgs(nameof(Count)));
        OnPropertyChanged(new PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
    }
}
