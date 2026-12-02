using System.Collections;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using IpcExplorer.Core;

namespace IpcExplorer.UI;

/// <summary>
/// Vista genérica de una pestaña. No sabe nada de ALPC, pipes o sockets: pinta las columnas
/// que declara el proveedor y se ocupa del refresco, el filtrado, la ordenación y el
/// resaltado de altas/bajas para todos por igual.
/// </summary>
public partial class ProviderTabView : UserControl
{
    private readonly IIpcProvider _provider;
    private readonly ObservableCollection<IpcRow> _rows = new();
    private readonly Dictionary<string, IpcRow> _index = new();
    private readonly ListCollectionView _view;
    private readonly string[] _filters;
    private readonly List<TextBox> _filterBoxes = new();
    private readonly CancellationTokenSource _cts = new();
    private string _search = "";
    private string _treeSignature = "";
    private bool _first = true;
    private bool _force;
    private long _nextDue;

    public ProviderTabView(IIpcProvider provider)
    {
        InitializeComponent();
        _provider = provider;
        _filters = new string[provider.Columns.Count];
        Array.Fill(_filters, "");

        BuildColumns();

        _view = (ListCollectionView)CollectionViewSource.GetDefaultView(_rows);
        _view.Filter = Matches;
        Table.ItemsSource = _view;

        if (!provider.HasTree)
        {
            SplitterColumn.Width = new GridLength(0);
            TreeColumn.Width = new GridLength(0);
            TreePanel.Visibility = Visibility.Collapsed;
        }

        Table.Sorting += OnSorting;
        Table.MouseDoubleClick += OnGridDoubleClick;
        Table.PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter && Table.SelectedItem is IpcRow row) { e.Handled = true; ShowDetail(row.Cells[0], row.Detail); }
        };
        Skeleton.MouseDoubleClick += (_, _) =>
        {
            if (Skeleton.SelectedItem is TreeNodeInfo { Detail: not null } node) ShowDetail(node.Text, node.Detail!);
        };
        SearchBox.TextChanged += (_, _) => { _search = SearchBox.Text.Trim(); RefreshView(); };
        ClearButton.Click += (_, _) =>
        {
            SearchBox.Clear();
            foreach (var box in _filterBoxes) box.Clear();
        };

        _ = RunLoopAsync();
    }

    /// <summary>Pide una lectura inmediata (botón "Actualizar ahora").</summary>
    public void ForceRefresh() => _force = true;

    public void Stop() => _cts.Cancel();

    // ---- columnas ------------------------------------------------------------------------

    private void BuildColumns()
    {
        for (int i = 0; i < _provider.Columns.Count; i++)
        {
            var def = _provider.Columns[i];
            int index = i;

            // Cabecera = título + caja de filtro de esa columna.
            var filter = new TextBox { FontSize = 11, Padding = new Thickness(3, 1, 3, 1), Margin = new Thickness(0, 4, 0, 0) };
            filter.TextChanged += (_, _) => { _filters[index] = filter.Text.Trim(); RefreshView(); };
            _filterBoxes.Add(filter);
            var header = new StackPanel();
            header.Children.Add(new TextBlock { Text = def.Header.ToUpperInvariant(), FontWeight = FontWeights.SemiBold });
            header.Children.Add(filter);

            var column = new DataGridTextColumn
            {
                Header = header,
                Width = new DataGridLength(def.Width),
                // Cells[i]: al sustituirse el array y notificarse "Cells", WPF reevalúa el enlace.
                Binding = new Binding($"Cells[{index}]") { Mode = BindingMode.OneWay },
                CanUserSort = true,
            };
            if (def.IsVerdict) column.ElementStyle = (Style)FindResource("VerdictText");
            Table.Columns.Add(column);
        }
    }

    // ---- bucle de actualización --------------------------------------------------------

    private async Task RunLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            // Solo refresca la pestaña visible (salvo la carga inicial), para no gastar CPU
            // enumerando la tabla de handles mientras se mira otra cosa.
            bool due = Environment.TickCount64 >= _nextDue && IsVisible && !Settings.Paused;
            if (_first || _force || due)
            {
                _force = false;
                await RefreshAsync();
                _nextDue = Environment.TickCount64 + (long)(Settings.IntervalSeconds * 1000);
            }
            try { await Task.Delay(150, _cts.Token); }
            catch (OperationCanceledException) { break; }
        }
    }

    private async Task RefreshAsync()
    {
        try
        {
            var watch = Stopwatch.StartNew();
            var token = _cts.Token;
            // El proveedor trabaja en el pool de hilos; la UI nunca se bloquea.
            var snapshot = await Task.Run(() => _provider.Collect(token), token);
            Apply(snapshot);
            StatusText.Text = $"{snapshot.Status}   ·   {watch.ElapsedMilliseconds} ms   ·   {DateTime.Now:HH:mm:ss}";
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            StatusText.Text = "Error al leer: " + ex.Message;
        }
        finally { _first = false; }
    }

    /// <summary>Fusiona la lectura nueva con la anterior marcando altas (verde) y bajas (rojo).</summary>
    private void Apply(ProviderSnapshot snapshot)
    {
        bool changed = false;

        // 1) Las bajas del ciclo anterior desaparecen; las altas vuelven a color normal.
        for (int i = _rows.Count - 1; i >= 0; i--)
        {
            var row = _rows[i];
            if (row.State == RowState.Removed) { _index.Remove(row.Key); _rows.RemoveAt(i); changed = true; }
            else if (row.State == RowState.Added) row.State = RowState.Normal;
        }

        // 2) Altas y actualizaciones.
        var seen = new HashSet<string>();
        foreach (var fresh in snapshot.Rows)
        {
            if (!seen.Add(fresh.Key)) continue;
            if (_index.TryGetValue(fresh.Key, out var existing))
            {
                changed |= existing.UpdateFrom(fresh);
            }
            else
            {
                fresh.State = _first ? RowState.Normal : RowState.Added;
                _rows.Add(fresh);
                _index[fresh.Key] = fresh;
                changed = true;
            }
        }

        // 3) Lo que ya no aparece queda marcado como baja durante un ciclo.
        foreach (var row in _rows)
            if (!seen.Contains(row.Key) && row.State != RowState.Removed) { row.State = RowState.Removed; changed = true; }

        if (changed) RefreshView(); else UpdateCount();

        // Árbol: solo se reconstruye si cambió, para no perder selección ni desplazamiento.
        if (snapshot.Tree is not null)
        {
            var sb = new StringBuilder();
            Flatten(snapshot.Tree, 0, sb);
            string signature = sb.ToString();
            if (signature != _treeSignature)
            {
                _treeSignature = signature;
                Skeleton.ItemsSource = new[] { snapshot.Tree };
            }
        }
    }

    private static void Flatten(TreeNodeInfo node, int depth, StringBuilder sb)
    {
        sb.Append(depth).Append(node.Verdict).Append(node.Text).Append('\n');
        foreach (var child in node.Children) Flatten(child, depth + 1, sb);
    }

    // ---- filtro y ordenación -------------------------------------------------------------

    private void RefreshView()
    {
        _view.Refresh();
        UpdateCount();
    }

    private void UpdateCount() => CountText.Text = $"{_view.Count} de {_rows.Count}";

    private static bool Contains(string text, string needle) =>
        text.Contains(needle, StringComparison.OrdinalIgnoreCase);

    /// <summary>Búsqueda global (cualquier celda) Y filtros por columna. "!x" = no contiene x.</summary>
    private bool Matches(object item)
    {
        if (item is not IpcRow row) return false;
        var cells = row.Cells;

        if (_search.Length > 0 && !cells.Any(c => Contains(c, _search))) return false;

        for (int i = 0; i < _filters.Length && i < cells.Length; i++)
        {
            string f = _filters[i];
            if (f.Length == 0) continue;
            if (f[0] == '!')
            {
                if (f.Length > 1 && Contains(cells[i], f[1..])) return false;
            }
            else if (!Contains(cells[i], f)) return false;
        }
        return true;
    }

    private void OnSorting(object sender, DataGridSortingEventArgs e)
    {
        // Ordenación propia: las celdas son texto, pero PID y puertos deben ordenarse como números.
        e.Handled = true;
        var direction = e.Column.SortDirection == ListSortDirection.Ascending
            ? ListSortDirection.Descending : ListSortDirection.Ascending;
        foreach (var c in Table.Columns) c.SortDirection = null;
        e.Column.SortDirection = direction;
        _view.CustomSort = new CellComparer(Table.Columns.IndexOf(e.Column), direction);
    }

    private sealed class CellComparer : IComparer
    {
        private readonly int _column;
        private readonly int _sign;

        public CellComparer(int column, ListSortDirection direction)
        {
            _column = column;
            _sign = direction == ListSortDirection.Ascending ? 1 : -1;
        }

        public int Compare(object? x, object? y)
        {
            string a = (x as IpcRow)?.Cells.ElementAtOrDefault(_column) ?? "";
            string b = (y as IpcRow)?.Cells.ElementAtOrDefault(_column) ?? "";
            int result = long.TryParse(a, out long na) && long.TryParse(b, out long nb)
                ? na.CompareTo(nb)
                : string.Compare(a, b, StringComparison.OrdinalIgnoreCase);
            return result * _sign;
        }
    }

    // ---- detalle --------------------------------------------------------------------------

    private void OnGridDoubleClick(object sender, MouseButtonEventArgs e)
    {
        // Solo cuenta el doble clic sobre una fila, no sobre cabeceras o barras de desplazamiento.
        var source = e.OriginalSource as DependencyObject;
        while (source is not null && source is not DataGridRow)
        {
            source = source is Visual
                ? VisualTreeHelper.GetParent(source)
                : LogicalTreeHelper.GetParent(source);
        }
        if (source is DataGridRow { Item: IpcRow row }) ShowDetail(row.Cells[0], row.Detail);
    }

    private void ShowDetail(string title, string text)
    {
        var window = new DetailWindow($"{_provider.Title} · {title}", text) { Owner = Window.GetWindow(this) };
        window.Show();
    }
}
