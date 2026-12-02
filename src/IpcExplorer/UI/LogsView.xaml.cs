using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using IpcExplorer.Config;
using IpcExplorer.Core;

namespace IpcExplorer.UI;

/// <summary>Pestaña "Logs y configuración": registro, copias de seguridad, exportación y estado.</summary>
public partial class LogsView : UserControl
{
    private readonly ObservableCollection<LogEntry> _entries = new();
    private readonly ListCollectionView _view;

    public LogsView()
    {
        InitializeComponent();
        foreach (var e in ActionLog.Snapshot()) _entries.Add(e);
        _view = new ListCollectionView(_entries) { Filter = Matches };
        _view.SortDescriptions.Add(new System.ComponentModel.SortDescription(nameof(LogEntry.Time), System.ComponentModel.ListSortDirection.Descending));
        LogGrid.ItemsSource = _view;

        LevelFilter.ItemsSource = new[] { "Todos los niveles", "Solo avisos y errores", "Solo errores", "Solo cambios aplicados (OK)" };
        LevelFilter.SelectedIndex = 0;
        LevelFilter.SelectionChanged += (_, _) => _view.Refresh();
        ShowDebug.Click += (_, _) => _view.Refresh();
        LogSearch.TextChanged += (_, _) => _view.Refresh();
        ClearView.Click += (_, _) => _entries.Clear();
        OpenLogs.Click += (_, _) => OpenFolder(AppPaths.Logs);
        LogGrid.SelectionChanged += (_, _) =>
        {
            if (LogGrid.SelectedItem is LogEntry e)
                LogDetail.Text = $"{e.Time:yyyy-MM-dd HH:mm:ss.fff}  [{e.LevelText}]  {e.Source}\n{e.Message}\n\n{e.Detail}";
        };

        ActionLog.Added += entry => Dispatcher.BeginInvoke(() =>
        {
            _entries.Add(entry);
            while (_entries.Count > 5000) _entries.RemoveAt(0);
            if (entry.Source == "Configuración" && entry.Level == LogLevel.Info && entry.Message.StartsWith("Resultado")) LoadBackups();
        });

        UndoLast.Click += async (_, _) => await RevertAsync(BackupStore.List().FirstOrDefault());
        RevertSelected.Click += async (_, _) => await RevertAsync(BackupList.SelectedItem as BackupRecord);
        ViewBackup.Click += (_, _) => ShowBackup(BackupList.SelectedItem as BackupRecord);
        ReloadBackups.Click += (_, _) => LoadBackups();
        ExportButton.Click += async (_, _) => await ExportAsync();
        ImportButton.Click += async (_, _) => await ImportAsync();
        RelaunchButton.Click += (_, _) => MainWindow.Instance.RelaunchAsAdmin();
        RelaunchButton.Visibility = SystemContext.IsAdmin ? Visibility.Collapsed : Visibility.Visible;

        // Selector de estilo visual (Terminal / Windows 11 / Windows 10).
        ThemeSelector.ItemsSource = ThemeManager.All.Select(x => x.Label).ToArray();
        int themeIdx = Array.FindIndex(ThemeManager.All, x => x.Theme == ThemeManager.Current);
        ThemeSelector.SelectedIndex = themeIdx < 0 ? 0 : themeIdx;
        ThemeDesc.Text = ThemeManager.All[ThemeSelector.SelectedIndex].Desc;
        ThemeSelector.SelectionChanged += (_, _) =>
        {
            int i = ThemeSelector.SelectedIndex;
            if (i < 0) return;
            var choice = ThemeManager.All[i];
            ThemeDesc.Text = choice.Desc;
            if (choice.Theme != ThemeManager.Current)
                // Se aplica en segundo plano: así termina este evento antes de recrear la ventana.
                Dispatcher.BeginInvoke(new Action(() => ThemeManager.Switch(choice.Theme)),
                    System.Windows.Threading.DispatcherPriority.Background);
        };

        StatusText.Text =
            $"Administrador : {(SystemContext.IsAdmin ? "sí (token elevado)" : "no")}\n" +
            $"Equipo        : {Environment.MachineName}\n" +
            $"Windows       : {Environment.OSVersion.VersionString}\n" +
            $"Usuario       : {Environment.UserDomainName}\\{Environment.UserName}\n" +
            $"Proceso       : PID {Environment.ProcessId} · {(Environment.Is64BitProcess ? "x64" : "x86")}\n" +
            $"Logs          : {AppPaths.Logs}\n" +
            $"Copias        : {AppPaths.Backups}\n" +
            $"Exportaciones : {AppPaths.Exports}";

        LoadBackups();
    }

    private bool Matches(object o)
    {
        if (o is not LogEntry e) return false;
        if (ShowDebug.IsChecked != true && e.Level == LogLevel.Debug) return false;
        switch (LevelFilter.SelectedIndex)
        {
            case 1 when e.Level is not (LogLevel.Warning or LogLevel.Error): return false;
            case 2 when e.Level != LogLevel.Error: return false;
            case 3 when e.Level != LogLevel.Success: return false;
        }
        string q = LogSearch.Text.Trim();
        return q.Length == 0 || e.Message.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               e.Source.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               (e.Detail?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false);
    }

    private void LoadBackups()
    {
        try { BackupList.ItemsSource = BackupStore.List(); }
        catch (Exception ex) { ActionLog.Warn("Copias", "No se pudieron listar las copias", ex.Message); }
    }

    private void ShowBackup(BackupRecord? record)
    {
        if (record is null) return;
        var sb = new StringBuilder($"{record.Summary}\nEquipo: {record.Machine}\nFichero: {record.File}\n\n");
        foreach (var e in record.Entries)
        {
            var s = SettingsCatalog.Find(e.SettingId);
            sb.AppendLine($"· {e.Name}");
            sb.AppendLine($"    {s?.Label(e.OldValue) ?? e.OldValue}  →  {s?.Label(e.NewValue) ?? e.NewValue}");
        }
        new DetailWindow("Copia de seguridad", sb.ToString()) { Owner = Window.GetWindow(this) }.Show();
    }

    private async Task RevertAsync(BackupRecord? record)
    {
        if (record is null)
        {
            MessageBox.Show(Window.GetWindow(this), "No hay copias de seguridad.", "Revertir", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        await SettingsStore.RefreshAsync();
        var snapshot = SettingsStore.Snapshot;
        var (changes, skipped) = await Task.Run(() => BackupStore.PlanRevert(record, snapshot));
        await ApplyHelper.ConfirmAndApplyAsync("Revertir cambios", "Revertir: " + record.Reason, changes, skipped);
        LoadBackups();
    }

    private async Task ExportAsync()
    {
        await SettingsStore.RefreshAsync();
        var snapshot = SettingsStore.Snapshot;
        try
        {
            string path = await Task.Run(() => ConfigExport.Export(snapshot));
            ExportResult.Text = path;
            OpenFolder(AppPaths.Exports);
        }
        catch (Exception ex) { ExportResult.Text = "Error: " + ex.Message; }
    }

    private async Task ImportAsync()
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Importar configuración de IPC Explorer",
            Filter = "Exportación de IPC Explorer (*.json)|*.json",
            InitialDirectory = AppPaths.Exports,
        };
        if (dialog.ShowDialog(Window.GetWindow(this)) != true) return;
        await SettingsStore.RefreshAsync();
        var snapshot = SettingsStore.Snapshot;
        try
        {
            var (changes, skipped) = await Task.Run(() => ConfigExport.PlanImport(dialog.FileName, snapshot));
            await ApplyHelper.ConfirmAndApplyAsync("Importar configuración", "Importar " + System.IO.Path.GetFileName(dialog.FileName),
                changes, skipped);
        }
        catch (Exception ex)
        {
            MessageBox.Show(Window.GetWindow(this), ex.Message, "Importar configuración", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private static void OpenFolder(string path)
    {
        try { Process.Start(new ProcessStartInfo("explorer.exe", $"\"{path}\"") { UseShellExecute = true }); }
        catch { }
    }
}
