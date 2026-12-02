using System.ComponentModel;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using IpcExplorer.Commands;
using IpcExplorer.Config;
using IpcExplorer.Core;

namespace IpcExplorer.UI;

/// <summary>Pestaña "Comandos": catálogo, parámetros acotados, ejecución y resultados.</summary>
public partial class CommandsView : UserControl
{
    /// <summary>Parámetro en pantalla: lista cerrada o número acotado.</summary>
    public sealed class ParamVm : INotifyPropertyChanged
    {
        private IReadOnlyList<ChoiceItem> _choices = Array.Empty<ChoiceItem>();
        private ChoiceItem? _selected;
        private string _number = "";

        public ParamVm(CommandParameter p)
        {
            Param = p;
            _number = p.Default ?? p.Min.ToString();
        }

        public CommandParameter Param { get; }
        public string Label => Param.Label;
        public bool IsChoice => Param.Kind == ParamKind.Choice;
        public bool IsNumber => Param.Kind == ParamKind.Number;
        public string Hint => IsNumber ? $"{Param.Min}–{Param.Max}" : Param.Help ?? $"{_choices.Count} opciones";

        public IReadOnlyList<ChoiceItem> Choices
        {
            get => _choices;
            set { _choices = value; Raise(nameof(Choices)); Raise(nameof(Hint)); }
        }

        public ChoiceItem? Selected
        {
            get => _selected;
            set { _selected = value; Raise(nameof(Selected)); }
        }

        public string Number
        {
            get => _number;
            set { _number = value; Raise(nameof(Number)); }
        }

        public string? Value(out string? error)
        {
            error = null;
            if (IsChoice)
            {
                if (_selected is null) error = $"Elige un valor para \"{Label}\"";
                return _selected?.Value;
            }
            if (!int.TryParse(_number, out int n) || n < Param.Min || n > Param.Max)
            {
                error = $"\"{Label}\" debe ser un número entre {Param.Min} y {Param.Max}";
                return null;
            }
            return n.ToString();
        }

        public event PropertyChangedEventHandler? PropertyChanged;
        private void Raise(string n) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(n));
    }

    public sealed class HistoryItem
    {
        public required CommandDefinition Command { get; init; }
        public required CommandResult Result { get; init; }
        public DateTime Time { get; } = DateTime.Now;
        public string Title => Command.Title;
        public string TimeText => Time.ToString("HH:mm:ss");
        public string Icon => Result.Success ? "✔" : Result.Denied ? "⛔" : "✖";
        public Brush Brush => (Brush)Application.Current.FindResource(Result.Success ? "Good" : Result.Denied ? "Warn" : "Bad");
    }

    private CommandDefinition? _current;
    private List<ParamVm> _params = new();
    private CancellationTokenSource? _cts;
    private CommandResult? _shown;
    private readonly List<HistoryItem> _history = new();

    public CommandsView()
    {
        InitializeComponent();
        BuildTree("");
        FilterBox.TextChanged += (_, _) => BuildTree(FilterBox.Text.Trim());
        Tree.SelectedItemChanged += async (_, e) =>
        {
            if (e.NewValue is TreeViewItem { Tag: CommandDefinition cmd }) await SelectAsync(cmd);
        };
        RunButton.Click += async (_, _) => await RunAsync();
        CancelButton.Click += (_, _) => _cts?.Cancel();
        ReloadParams.Click += async (_, _) => { if (_current is not null) await LoadParamsAsync(_current); };
        ElevateButton.Click += (_, _) => MainWindow.Instance.RelaunchAsAdmin();
        CopyButton.Click += (_, _) => CopyResult();
        History.SelectionChanged += (_, _) =>
        {
            if (History.SelectedItem is HistoryItem h) ShowResult(h.Command, h.Result);
        };
        ResultGrid.MouseDoubleClick += OnRowDoubleClick;
    }

    // ---- catálogo -------------------------------------------------------------------------------

    private void BuildTree(string filter)
    {
        Tree.Items.Clear();
        foreach (var group in CommandCatalog.All.GroupBy(c => c.Category))
        {
            var cmds = group.Where(c => filter.Length == 0 ||
                                        c.Title.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                                        c.Description.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                                        c.Apis.Contains(filter, StringComparison.OrdinalIgnoreCase)).ToList();
            if (cmds.Count == 0) continue;
            var header = new TextBlock
            {
                Text = $"{group.Key}  ({cmds.Count})",
                FontWeight = FontWeights.SemiBold,
                Foreground = (Brush)FindResource(group.Key == CommandCatalog.CatActions ? "Bad" : "Accent"),
                Margin = new Thickness(0, 6, 0, 2),
            };
            var node = new TreeViewItem { Header = header, IsExpanded = true };
            foreach (var cmd in cmds)
            {
                var row = new StackPanel { Orientation = Orientation.Horizontal };
                row.Children.Add(new TextBlock { Text = cmd.Title, Margin = new Thickness(0, 2, 6, 2) });
                if (cmd.RequiresAdmin) row.Children.Add(Badge("admin", "Warn"));
                if (cmd.Modifies) row.Children.Add(Badge("modifica", "Bad"));
                node.Items.Add(new TreeViewItem { Header = row, Tag = cmd, ToolTip = cmd.Description });
            }
            Tree.Items.Add(node);
        }
    }

    private Border Badge(string text, string brush) => new()
    {
        BorderBrush = (Brush)FindResource(brush),
        BorderThickness = new Thickness(1),
        CornerRadius = new CornerRadius(7),
        Padding = new Thickness(5, 0, 5, 0),
        Margin = new Thickness(0, 0, 4, 0),
        VerticalAlignment = VerticalAlignment.Center,
        Child = new TextBlock { Text = text, FontSize = 10, Foreground = (Brush)FindResource(brush) },
    };

    /// <summary>Selecciona un comando por id (lo usa el mapa con "comandos relacionados").</summary>
    public void Select(string id)
    {
        FilterBox.Text = "";
        foreach (TreeViewItem group in Tree.Items)
            foreach (TreeViewItem item in group.Items)
                if (item.Tag is CommandDefinition c && c.Id == id)
                {
                    item.IsSelected = true;
                    item.BringIntoView();
                    return;
                }
    }

    private async Task SelectAsync(CommandDefinition cmd)
    {
        _current = cmd;
        CmdCategory.Text = cmd.Category.ToUpperInvariant();
        CmdTitle.Text = cmd.Title;
        CmdDescription.Text = cmd.Description + (cmd.Warning is null ? "" : "\n⚠ " + cmd.Warning);
        CmdApis.Text = cmd.Apis.Length > 0 ? "API: " + cmd.Apis : "";
        AdminPill.Visibility = cmd.RequiresAdmin ? Visibility.Visible : Visibility.Collapsed;
        ModifiesPill.Visibility = cmd.Modifies ? Visibility.Visible : Visibility.Collapsed;

        bool blocked = cmd.RequiresAdmin && !SystemContext.IsAdmin;
        ElevateButton.Visibility = blocked ? Visibility.Visible : Visibility.Collapsed;
        RunButton.IsEnabled = !blocked;
        ReloadParams.IsEnabled = cmd.Parameters.Any(p => p.Kind == ParamKind.Choice);
        await LoadParamsAsync(cmd);
    }

    private async Task LoadParamsAsync(CommandDefinition cmd)
    {
        _params = cmd.Parameters.Select(p => new ParamVm(p)).ToList();
        Params.ItemsSource = _params;
        if (_params.Count == 0) { ParamStatus.Text = "Sin parámetros."; return; }

        ParamStatus.Text = "Cargando opciones…";
        foreach (var vm in _params.Where(p => p.IsChoice && p.Param.Choices is not null))
        {
            // Las listas (pipes, recursos, sesiones...) se generan en vivo en segundo plano.
            var choices = await Task.Run(() =>
            {
                try { return vm.Param.Choices!(); }
                catch { return (IReadOnlyList<ChoiceItem>)Array.Empty<ChoiceItem>(); }
            });
            if (_current != cmd) return;
            vm.Choices = choices;
            vm.Selected = choices.FirstOrDefault(c => c.Value.Equals(vm.Param.Default, StringComparison.OrdinalIgnoreCase))
                          ?? choices.FirstOrDefault();
        }
        var empty = _params.Where(p => p.IsChoice && p.Choices.Count == 0).Select(p => p.Label).ToList();
        ParamStatus.Text = empty.Count == 0 ? "" : $"Sin opciones disponibles para: {string.Join(", ", empty)}" +
                                                  (SystemContext.IsAdmin ? "" : " (puede requerir administrador)");
    }

    // ---- ejecución ------------------------------------------------------------------------------

    private async Task RunAsync()
    {
        if (_current is null) return;
        var cmd = _current;

        var args = new Dictionary<string, string>();
        foreach (var p in _params)
        {
            string? v = p.Value(out string? error);
            if (error is not null) { ParamStatus.Text = error; return; }
            args[p.Param.Name] = v!;
        }

        if (cmd.Modifies)
        {
            var item = new ConfirmItem(cmd.Title,
                string.Join("\n", args.Select(a => $"{a.Key} = {a.Value}")) + (cmd.Apis.Length > 0 ? "\n" + cmd.Apis : ""),
                cmd.Risk, cmd.Warning);
            var dialog = new ConfirmWindow("Ejecutar acción", cmd.Description, new[] { item }, applyText: "Ejecutar")
            { Owner = Window.GetWindow(this) };
            if (dialog.ShowDialog() != true) return;
        }

        _cts = new CancellationTokenSource();
        RunButton.IsEnabled = false;
        CancelButton.IsEnabled = true;
        RunBar.Visibility = Visibility.Visible;
        try
        {
            var token = _cts.Token;
            var result = await Task.Run(() => CommandRunner.Run(cmd, args, token));
            ShowResult(cmd, result);
            _history.Insert(0, new HistoryItem { Command = cmd, Result = result });
            if (_history.Count > 60) _history.RemoveAt(_history.Count - 1);
            History.ItemsSource = null;
            History.ItemsSource = _history;
            if (cmd.Modifies) _ = SettingsStore.RefreshAsync();
        }
        finally
        {
            RunButton.IsEnabled = !(cmd.RequiresAdmin && !SystemContext.IsAdmin);
            CancelButton.IsEnabled = false;
            RunBar.Visibility = Visibility.Collapsed;
        }
    }

    private void ShowResult(CommandDefinition cmd, CommandResult r)
    {
        _shown = r;
        ResultHeader.Visibility = Visibility.Visible;
        ResultTabs.Visibility = Visibility.Visible;
        string brush = r.Success ? "Good" : r.Denied ? "Warn" : "Bad";
        ResultIcon.Text = r.Success ? "✔" : r.Denied ? "⛔" : "✖";
        ResultIcon.Foreground = (Brush)FindResource(brush);
        ResultHeader.BorderBrush = (Brush)FindResource(brush);
        ResultSummary.Text = $"{cmd.Title} — {r.Summary}";
        ResultTime.Text = $"{r.Elapsed.TotalMilliseconds:0} ms";

        ResultGrid.Columns.Clear();
        if (r.Headers is { Length: > 0 })
        {
            for (int i = 0; i < r.Headers.Length; i++)
                ResultGrid.Columns.Add(new DataGridTextColumn
                {
                    Header = r.Headers[i],
                    Binding = new Binding($"[{i}]"),
                    Width = DataGridLength.Auto,
                    MaxWidth = 520,
                });
            ResultGrid.ItemsSource = r.Rows;
            TableTab.Visibility = Visibility.Visible;
            TableTab.Header = $"Tabla ({r.Rows.Count})";
            ResultTabs.SelectedItem = TableTab;
        }
        else
        {
            ResultGrid.ItemsSource = null;
            TableTab.Visibility = Visibility.Collapsed;
            ResultTabs.SelectedItem = TextTab;
        }
        ResultText.Text = r.Text.Length > 0 ? r.Text : r.Summary;
    }

    private void CopyResult()
    {
        if (_shown is null) return;
        var sb = new StringBuilder(_shown.Summary).AppendLine().AppendLine();
        if (_shown.Headers is not null)
        {
            sb.AppendLine(string.Join("\t", _shown.Headers));
            foreach (var row in _shown.Rows) sb.AppendLine(string.Join("\t", row));
            sb.AppendLine();
        }
        sb.Append(_shown.Text);
        try { Clipboard.SetText(sb.ToString()); } catch { }
    }

    private void OnRowDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (_shown?.Headers is null || ResultGrid.SelectedItem is not string[] row) return;
        var sb = new StringBuilder();
        for (int i = 0; i < row.Length && i < _shown.Headers.Length; i++)
            sb.AppendLine($"{_shown.Headers[i]}:\n  {row[i]}\n");
        new DetailWindow(row.FirstOrDefault() ?? "Detalle", sb.ToString()) { Owner = Window.GetWindow(this) }.Show();
    }
}
