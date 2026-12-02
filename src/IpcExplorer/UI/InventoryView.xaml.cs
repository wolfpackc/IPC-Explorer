using System.Globalization;
using System.Windows.Controls;
using System.Windows.Input;
using IpcExplorer.Core;
using IpcExplorer.Providers;

namespace IpcExplorer.UI;

/// <summary>Las cuatro pestañas de inventario de V1, ahora agrupadas bajo "Inventario".</summary>
public partial class InventoryView : UserControl
{
    private readonly List<ProviderTabView> _views = new();

    public InventoryView()
    {
        InitializeComponent();

        // Una pestaña = un proveedor (arquitectura modular de V1).
        var pipes = new NamedPipeProvider();
        var providers = new IIpcProvider[]
        {
            new AlpcPortProvider(),
            pipes,
            new SocketProvider(),
            new SmbServerProvider(pipes),
        };
        foreach (var provider in providers)
        {
            var view = new ProviderTabView(provider);
            _views.Add(view);
            InnerTabs.Items.Add(new TabItem { Header = provider.Title, Content = view });
        }

        RefreshButton.Click += (_, _) => { foreach (var v in _views) if (v.IsVisible) v.ForceRefresh(); };
        PauseBox.Click += (_, _) => Settings.Paused = PauseBox.IsChecked == true;
        ProbeBox.Click += (_, _) => Settings.ProbePipes = ProbeBox.IsChecked == true;
        IntervalBox.LostFocus += (_, _) => ApplyInterval();
        IntervalBox.KeyDown += (_, e) => { if (e.Key == Key.Enter) ApplyInterval(); };
    }

    private void ApplyInterval()
    {
        string text = IntervalBox.Text.Trim().Replace(',', '.');
        if (double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out double seconds))
            Settings.IntervalSeconds = seconds;
        IntervalBox.Text = Settings.IntervalSeconds.ToString("0.##", CultureInfo.InvariantCulture);
    }
}
