using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using IpcExplorer.Config;

namespace IpcExplorer.UI;

/// <summary>
/// Lista editable de ajustes. Se usa en "Rol y servicios", "Protocolos SMB" y "Políticas" con
/// distinto filtro. Los cambios se acumulan como pendientes y se aplican juntos tras confirmar.
/// </summary>
public partial class SettingsPanel : UserControl
{
    private readonly List<SettingCardVm> _cards;
    private readonly ListCollectionView _view;
    private bool _loading;

    public SettingsPanel(string title, string subtitle, Func<SettingDefinition, bool> filter, bool showHeader = true)
    {
        InitializeComponent();
        TitleText.Text = title;
        SubtitleText.Text = subtitle;
        HeaderBlock.Visibility = showHeader ? Visibility.Visible : Visibility.Collapsed;

        _cards = SettingsCatalog.All.Where(filter).Select(s => new SettingCardVm(s)).ToList();
        foreach (var c in _cards) c.PropertyChanged += OnCardChanged;

        _view = new ListCollectionView(_cards);
        _view.GroupDescriptions.Add(new PropertyGroupDescription(nameof(SettingCardVm.Category)));
        _view.Filter = Matches;
        Cards.ItemsSource = _view;

        SearchBox.TextChanged += (_, _) => _view.Refresh();
        RiskyOnly.Click += (_, _) => _view.Refresh();
        HideUnavailable.Click += (_, _) => _view.Refresh();
        ReloadButton.Click += async (_, _) => await SettingsStore.RefreshAsync();
        DiscardButton.Click += (_, _) => { foreach (var c in _cards) c.Reset(); UpdatePending(); };
        ApplyButton.Click += async (_, _) => await ApplyPendingAsync();

        SettingsStore.Changed += OnStoreChanged;
        Loaded += (_, _) => OnStoreChanged();
    }

    private bool Matches(object o)
    {
        if (o is not SettingCardVm c) return false;
        if (HideUnavailable.IsChecked == true && !c.Available) return false;
        if (RiskyOnly.IsChecked == true && c.CurrentRisk < Risk.Medium) return false;
        string q = SearchBox.Text.Trim();
        return q.Length == 0 || c.SearchText.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private async void OnStoreChanged()
    {
        LoadingBar.Visibility = SettingsStore.Loading ? Visibility.Visible : Visibility.Collapsed;
        if (SettingsStore.Loading || _loading) return;
        _loading = true;
        try
        {
            var snapshot = SettingsStore.Snapshot;
            // La lectura toca registro y SCM: en segundo plano.
            var states = await Task.Run(() => _cards.Select(c => c.Def.Read(snapshot)).ToList());
            for (int i = 0; i < _cards.Count; i++)
                if (!_cards[i].IsPending) _cards[i].Update(states[i]);   // no se pisa lo que el usuario está editando
            _view.Refresh();
            SnapshotText.Text = snapshot == SystemSnapshot.Empty ? "" : $"Leído a las {snapshot.Time:HH:mm:ss}";
            UpdatePending();
        }
        finally { _loading = false; }
    }

    private void OnCardChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is null or nameof(SettingCardVm.IsPending)) UpdatePending();
    }

    private void UpdatePending()
    {
        int n = _cards.Count(c => c.IsPending);
        PendingBar.Visibility = n > 0 ? Visibility.Visible : Visibility.Collapsed;
        int risky = _cards.Count(c => c.IsPending && c.EditRisk >= Risk.High);
        PendingText.Text = $"{n} cambio(s) pendiente(s)" + (risky > 0 ? $" · {risky} de riesgo alto" : "");
    }

    private async Task ApplyPendingAsync()
    {
        var pending = _cards.Where(c => c.IsPending).ToList();
        var errors = pending.Select(c => c.Validate()).Where(e => e is not null).ToList();
        if (errors.Count > 0)
        {
            MessageBox.Show(MainWindow.Instance, string.Join("\n", errors), "Valores no válidos", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        var changes = pending.Select(c => new ChangeRequest(c.Def, c.State, c.EditValue!)).ToList();
        var report = await ApplyHelper.ConfirmAndApplyAsync(TitleText.Text.Length > 0 ? TitleText.Text : "Aplicar ajustes",
            "Cambios manuales: " + string.Join(", ", pending.Select(p => p.Name)), changes);
        // Tras aplicar (o si falló a medias) se descartan las ediciones y se relee el estado real.
        if (report is not null)
        {
            foreach (var c in pending) c.Reset();
            OnStoreChanged();
        }
        UpdatePending();
    }
}
