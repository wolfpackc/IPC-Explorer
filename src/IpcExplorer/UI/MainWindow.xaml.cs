using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using IpcExplorer.Config;
using IpcExplorer.Core;

namespace IpcExplorer.UI;

/// <summary>
/// Ventana principal. Organización por pestañas:
///   0 Inventario (V1: ALPC, pipes, sockets, servidor SMB en vivo)
///   1 Comandos   2 Visualización   3 Rol y servicios   4 Protocolos SMB
///   5 Políticas  6 Recursos compartidos   7 Logs y configuración
/// Más un panel lateral de flujo que se puede mostrar en cualquier pestaña.
/// </summary>
public partial class MainWindow : Window
{
    public static MainWindow Instance { get; private set; } = null!;

    /// <summary>Pestaña seleccionada ahora mismo (para conservarla al cambiar de estilo).</summary>
    public int CurrentTab => Tabs.SelectedIndex;

    private readonly CommandsView _commands;
    private FlowMapView? _sideMap;
    private int _busyDepth;

    public MainWindow()
    {
        Instance = this;
        InitializeComponent();
        DarkTitleBar.Apply(this, ThemeManager.Current == AppTheme.Terminal);

        // Con token elevado se habilita SeDebugPrivilege (solo en este proceso) para leer handles ajenos.
        SystemContext.TryEnableDebugPrivilege();

        bool admin = SystemContext.IsAdmin;
        var color = (Brush)FindResource(admin ? "Good" : "Warn");
        AdminText.Text = admin ? "ADMINISTRADOR" : "USUARIO ESTÁNDAR · solo lectura parcial";
        AdminText.Foreground = color;
        AdminBadge.BorderBrush = color;
        RelaunchButton.Visibility = admin ? Visibility.Collapsed : Visibility.Visible;
        RelaunchButton.Click += (_, _) => RelaunchAsAdmin();
        MachineText.Text = $"{Environment.MachineName} · {Environment.OSVersion.Version}";

        _commands = new CommandsView();
        var map = new FlowMapView(compact: false);
        map.CommandRequested += ShowCommand;

        AddTab("Inventario", new InventoryView());
        AddTab("Comandos", _commands);
        AddTab("Visualización", map);
        AddTab("Rol y servicios", new RoleView());
        AddTab("Protocolos SMB", new ProtocolsView());
        AddTab("Políticas", new SettingsPanel("Políticas SMB, autenticación y red",
            "Todo lo que no es un servicio ni un protocolo: firma y cifrado, NTLM/LM, sesión nula, recursos " +
            "administrativos, NetBIOS, firewall, auditoría y rendimiento.",
            s => !s.Category.StartsWith("Rol") && !s.Category.StartsWith("Protocolos")));
        AddTab("Recursos compartidos", new SharesView());
        AddTab("Logs y configuración", new LogsView());

        FlowToggle.Click += (_, _) => SetSidePanel(FlowToggle.IsChecked == true);

        Loaded += async (_, _) =>
        {
            if (App.StartTab > 0 && App.StartTab < Tabs.Items.Count) Tabs.SelectedIndex = App.StartTab;
            await SettingsStore.RefreshAsync();
        };
    }

    private void AddTab(string header, UIElement content) =>
        Tabs.Items.Add(new TabItem { Header = header, Content = content });

    private void SetSidePanel(bool visible)
    {
        if (visible && _sideMap is null)
        {
            _sideMap = new FlowMapView(compact: true);
            _sideMap.CommandRequested += ShowCommand;
            SidePanel.Child = _sideMap;
        }
        SideSplitterColumn.Width = new GridLength(visible ? 4 : 0);
        SideColumn.Width = new GridLength(visible ? 520 : 0);
        SidePanel.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>Lleva a la pestaña Comandos con un comando seleccionado (desde el mapa).</summary>
    public void ShowCommand(string commandId)
    {
        Tabs.SelectedIndex = 1;
        _commands.Select(commandId);
    }

    public void RelaunchAsAdmin()
    {
        if (AdminRelauncher.TryRelaunchElevated(Tabs.SelectedIndex))
            Application.Current.Shutdown();
    }

    public void ShowBusy(string text)
    {
        _busyDepth++;
        BusyText.Text = text;
        BusyOverlay.Visibility = Visibility.Visible;
    }

    public void SetBusyText(string text) => BusyText.Text = text;

    public void HideBusy()
    {
        _busyDepth = Math.Max(0, _busyDepth - 1);
        if (_busyDepth == 0) BusyOverlay.Visibility = Visibility.Collapsed;
    }

    public void MarkRebootPending()
    {
        RebootBadge.Visibility = Visibility.Visible;
        ActionLog.Warn("Configuración", "Hay cambios que requieren reiniciar el equipo para surtir efecto.");
    }
}
