using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using IpcExplorer.Config;

namespace IpcExplorer.UI;

/// <summary>Pestaña "Rol y servicios": rol actual, perfiles de rol y ajustes de servicios y drivers.</summary>
public partial class RoleView : UserControl
{
    public sealed class ProfileVm
    {
        public ProfileVm(ProfileDefinition p) => Profile = p;
        public ProfileDefinition Profile { get; }
        public string Name => Profile.Name;
        public string Summary => Profile.Summary;
        public string Details => Profile.Details;
        public string RiskText => Profile.Risk switch
        {
            Risk.Critical => "crítico", Risk.High => "alto", Risk.Medium => "medio", Risk.Low => "bajo", _ => "seguro",
        };
        public Brush Border => (Brush)Application.Current.FindResource(Profile.Risk switch
        {
            Risk.Critical or Risk.High => "Bad", Risk.Medium => "Warn", _ => "Line",
        });
    }

    public RoleView()
    {
        InitializeComponent();
        var profiles = ProfileCatalog.All.Select(p => new ProfileVm(p)).ToList();
        profiles.Add(new ProfileVm(ProfileCatalog.WindowsDefaults()));
        Profiles.ItemsSource = profiles;

        PanelHost.Child = new SettingsPanel("Servicios, drivers y detección de red",
            "Tipo de inicio y estado de cada servicio, más los drivers del kernel de la pila SMB.",
            s => s.Category.StartsWith("Rol"), showHeader: false);

        RefreshRoleButton.Click += async (_, _) => await SettingsStore.RefreshAsync();
        SettingsStore.Changed += () => _ = UpdateRoleAsync();
        Loaded += (_, _) => _ = UpdateRoleAsync();
    }

    private async Task UpdateRoleAsync()
    {
        if (SettingsStore.Loading) return;
        var snap = SettingsStore.Snapshot;
        var (server, ws, fw, nb) = await Task.Run(() => (
            ServiceManager.Query("LanmanServer"),
            ServiceManager.Query("LanmanWorkstation"),
            new[] { "fw.fps.Domain", "fw.fps.Private", "fw.fps.Public" }
                .Select(id => (id, SettingsCatalog.Find(id)!.Read(snap))).ToList(),
            SettingsCatalog.Find("netbt.NetbiosOptions")!.Read(snap)));

        RoleText.Text = (server.Running, ws.Running) switch
        {
            (true, true) => "Cliente + servidor",
            (true, false) => "Solo servidor",
            (false, true) => "Solo cliente",
            _ => "SMB deshabilitado",
        };
        ServerState.Text = $"{server.StateText} · {ServiceInfo.StartModeText(server.StartMode)}";
        ServerState.Foreground = (Brush)FindResource(server.Running ? "Good" : "Muted");
        WorkstationState.Text = $"{ws.StateText} · {ServiceInfo.StartModeText(ws.StartMode)}";
        WorkstationState.Foreground = (Brush)FindResource(ws.Running ? "Good" : "Muted");

        var open = fw.Where(f => f.Item2.Value == "true").Select(f => f.id.Split('.')[2] switch
        {
            "Domain" => "dominio", "Private" => "privada", _ => "pública",
        }).ToList();
        bool fwUnknown = fw.All(f => f.Item2.Value is null);
        FirewallState.Text = fwUnknown ? "desconocido" : open.Count == 0 ? "bloqueado en todas" : "permitido en " + string.Join(", ", open);
        FirewallState.Foreground = (Brush)FindResource(open.Contains("pública") ? "Bad" : "Text");
        NetbiosState.Text = SettingsCatalog.Find("netbt.NetbiosOptions")!.Label(nb.Value);
    }

    private async void OnApplyProfile(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is not ProfileVm vm) return;
        var p = vm.Profile;
        var snapshot = SettingsStore.Snapshot;
        var (changes, skipped) = await Task.Run(() => SettingsEngine.Plan(p.Targets, snapshot));
        await ApplyHelper.ConfirmAndApplyAsync($"Perfil: {p.Name}", $"Perfil \"{p.Name}\"", changes, skipped, p.Warning);
        await UpdateRoleAsync();
    }
}
