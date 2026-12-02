using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using IpcExplorer.Commands;
using IpcExplorer.Config;

namespace IpcExplorer.UI;

/// <summary>Pestaña "Protocolos SMB": matriz SMB1/2/3 × servidor/cliente, prueba en vivo y ajustes finos.</summary>
public partial class ProtocolsView : UserControl
{
    public sealed class CellVm
    {
        public CellVm(ProtocolCell cell) => Cell = cell;
        public ProtocolCell Cell { get; }
        public string Role => Cell.Role.ToUpperInvariant();
        public string Protocol => Cell.Protocol;
        public string Dialects => Cell.Dialects;
        public bool? Enabled => Cell.Enabled;
        public bool CanToggle => Cell.CanToggle && Cell.Enabled is not null;
        public string StateText => Cell.StateText;
        public string? Limitation => Cell.Limitation;
        public bool HasLimitation => !string.IsNullOrEmpty(Cell.Limitation);
        private bool Smb1On => Cell.Protocol == "SMB 1.0" && Cell.Enabled == true;
        public Brush StateBrush => Res(Smb1On ? "Bad" : Cell.Enabled == true ? "Good" : Cell.Enabled == false ? "Muted" : "Warn");
        public Brush Border => Res(Smb1On ? "Bad" : "Line");
        private static Brush Res(string key) => (Brush)Application.Current.FindResource(key);
    }

    public ProtocolsView()
    {
        InitializeComponent();
        PanelHost.Child = new SettingsPanel("Ajustes de protocolo",
            "Parámetros individuales de servidor y cliente, características opcionales de Windows y drivers.",
            s => s.Category.StartsWith("Protocolos"), showHeader: false);

        SettingsStore.Changed += () => _ = RebuildAsync();
        Loaded += (_, _) => _ = RebuildAsync();
        ProbeSmb2.Click += async (_, _) => await ProbeAsync(false);
        ProbeSmb1.Click += async (_, _) => await ProbeAsync(true);
    }

    private async Task RebuildAsync()
    {
        LoadingBar.Visibility = SettingsStore.Loading ? Visibility.Visible : Visibility.Collapsed;
        if (SettingsStore.Loading) return;
        var snap = SettingsStore.Snapshot;
        var cells = await Task.Run(() => ProtocolMatrix.Build(snap));
        // Orden: fila servidor y fila cliente, cada una SMB1 · SMB2 · SMB3.
        Matrix.ItemsSource = cells.OrderBy(c => c.Role == "Servidor" ? 0 : 1).ThenBy(c => c.Protocol).Select(c => new CellVm(c)).ToList();
    }

    private async void OnToggle(object sender, RoutedEventArgs e)
    {
        if (sender is not CheckBox box || box.Tag is not CellVm vm) return;
        bool wanted = box.IsChecked == true;
        box.IsChecked = vm.Enabled;   // el interruptor refleja el sistema, no el clic, hasta que se aplique

        var cell = vm.Cell;
        var targets = cell.TargetsFor(wanted);
        if (targets.Count == 0)
        {
            MessageBox.Show(MainWindow.Instance, cell.Limitation ?? "No hay ningún ajuste que cambiar en esta versión de Windows.",
                $"{cell.Role} · {cell.Protocol}", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var snapshot = SettingsStore.Snapshot;
        var (changes, skipped) = await Task.Run(() => SettingsEngine.Plan(targets, snapshot));
        string? warning = wanted ? cell.EnableWarning : null;
        if (!wanted && cell.Protocol != "SMB 1.0" && cell.Limitation is not null) warning = cell.Limitation;
        await ApplyHelper.ConfirmAndApplyAsync($"{(wanted ? "Habilitar" : "Deshabilitar")} {cell.Protocol} ({cell.Role.ToLowerInvariant()})",
            $"{cell.Role} {cell.Protocol} → {(wanted ? "habilitado" : "deshabilitado")}", changes, skipped, warning);
    }

    private async Task ProbeAsync(bool smb1)
    {
        ProbeOutput.Text = "Probando…";
        var sb = new StringBuilder();
        var cmd = CommandCatalog.Find(smb1 ? "net.smb1" : "net.smb2")!;
        var result = await Task.Run(() => CommandRunner.Run(cmd,
            new Dictionary<string, string> { ["target"] = "127.0.0.1" }, CancellationToken.None));
        sb.AppendLine((result.Success ? "✔ " : "✖ ") + result.Summary);
        sb.AppendLine();
        foreach (var row in result.Rows) sb.AppendLine($"{row[0]}: {row[1]}");
        if (smb1)
        {
            int cut = result.Text.IndexOf("PETICIÓN", StringComparison.Ordinal);
            sb.AppendLine(cut > 0 ? result.Text[..cut].Trim() : result.Text);
        }
        ProbeOutput.Text = sb.ToString();
    }
}
