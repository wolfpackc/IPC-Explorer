using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media.Imaging;
using IpcExplorer.Commands;
using IpcExplorer.Core;
using IpcExplorer.Visualization;
using NtApiDotNet;

namespace IpcExplorer.UI;

/// <summary>
/// Explorador de recursos compartidos: lista los recursos (NetShareEnum) y navega por su
/// contenido, por SMB (\\equipo\recurso, pasando por el redirector y el servidor) o directamente
/// por la ruta local. Para cada fichero: vista previa, metadatos y permisos.
/// </summary>
public partial class SharesView : UserControl
{
    public sealed class EntryVm
    {
        public required string FullPath { get; init; }
        public required string Name { get; init; }
        public required bool IsDir { get; init; }
        public long Size { get; init; }
        public DateTime ModifiedTime { get; init; }
        public string Kind => IsDir ? "Carpeta" : ImageInfo.Category(System.IO.Path.GetExtension(Name));
        public string Glyph => IsDir ? "📁" : Kind switch
        {
            "Imagen" => "🖼", "Documento" => "📄", "Audio" => "🎵", "Vídeo" => "🎞", "Comprimido" => "🗜",
            "Ejecutable / script" => "⚙", _ => "·",
        };
        public string SizeText => IsDir ? "" : CommandCatalog.FormatBytes((ulong)Size);
        public string Modified => ModifiedTime == default ? "" : ModifiedTime.ToString("g");
    }

    private const int MaxPreviewBytes = 256 * 1024;
    private ShareService.ShareEntry? _share;
    private string? _root;
    private string? _current;
    private EntryVm? _selectedFile;
    private CancellationTokenSource? _cts;

    public SharesView()
    {
        InitializeComponent();
        // Solo este equipo: por su nombre, por localhost o por loopback (los tres pasan por SMB).
        HostBox.ItemsSource = new[] { "localhost", "127.0.0.1", Environment.MachineName };
        HostBox.SelectedIndex = 0;
        ModeBox.ItemsSource = new[] { "Por SMB (\\\\equipo\\recurso)", "Por ruta local (sin SMB)" };
        ModeBox.SelectedIndex = 0;

        RefreshButton.Click += async (_, _) => await LoadSharesAsync();
        ShareList.SelectionChanged += async (_, _) => await OpenShareAsync();
        Entries.MouseDoubleClick += async (_, e) => await OnEntryActivatedAsync(e);
        Entries.SelectionChanged += async (_, _) => await OnEntrySelectedAsync();
        UpButton.Click += async (_, _) => await GoUpAsync();
        HashButton.Click += async (_, _) => await HashAsync();
        LabCreate.Click += async (_, _) => await LabAsync(create: true);
        LabDelete.Click += async (_, _) => await LabAsync(create: false);
        Loaded += async (_, _) => { if (ShareList.Items.Count == 0) await LoadSharesAsync(); };
    }

    private string Host => HostBox.SelectedItem as string ?? "localhost";
    private bool ViaSmb => ModeBox.SelectedIndex == 0;

    // ---- recursos -----------------------------------------------------------------------------

    private async Task LoadSharesAsync()
    {
        string host = Host;
        var flow = FlowBus.Begin("Explorador: listar recursos");
        var step = flow.Step(Nodes.App, Nodes.SmbServer, "srvsvc NetrShareEnum");
        var (shares, level, error) = await Task.Run(() =>
        {
            var list = ShareService.Enumerate(host, out int lv, out string? err);
            return (list, lv, err);
        });
        if (error is not null) step.Fail(error); else step.Ok($"{shares.Count} recursos");
        FlowBus.SetNodeInfo(Nodes.Shares, shares.Count.ToString());
        ShareList.ItemsSource = shares;
        LevelText.Text = error is not null ? "Error: " + error
            : $"{shares.Count} recursos · información de nivel {level}" + (level < 502 ? " (ejecuta como administrador para ver rutas y permisos)" : "");
    }

    private async Task OpenShareAsync()
    {
        if (ShareList.SelectedItem is not ShareService.ShareEntry share) return;
        _share = share;
        ShowShareInfo(share);

        if (share.IsIpc)
        {
            await ShowIpcPipesAsync();
            return;
        }
        if ((share.Type & 0xFF) != 0)
        {
            ShowError("Este recurso no es de disco (impresora o dispositivo): no tiene ficheros que listar.");
            Entries.ItemsSource = null;
            return;
        }

        if (ViaSmb) _root = ShareService.UncPath(Host, share.Name);
        else if (!string.IsNullOrEmpty(share.Path)) _root = share.Path;
        else
        {
            ShowError("La ruta local del recurso solo se conoce con información de nivel 502 (administrador). Usa el acceso por SMB.");
            return;
        }
        await NavigateAsync(_root);
        _ = LoadSharePermissionsAsync(share);
    }

    private void ShowShareInfo(ShareService.ShareEntry s)
    {
        ShareInfo.Text =
            $"Nombre    : {s.Name}\nTipo      : {s.TypeText}\nRuta      : {s.Path ?? "(requiere administrador)"}\n" +
            $"Usos      : {(s.CurrentUses?.ToString() ?? "—")}{(s.MaxUses is > 0 ? $" de {s.MaxUses}" : "")}\n" +
            $"Comentario: {s.Remark}\nUNC       : {ShareService.UncPath(Host, s.Name)}";
    }

    private async Task LoadSharePermissionsAsync(ShareService.ShareEntry share)
    {
        string host = Host;
        var text = await Task.Run(() =>
        {
            var sb = new StringBuilder();
            sb.AppendLine($"PERMISOS DEL RECURSO \"{share.Name}\" (pestaña Compartir)");
            sb.AppendLine(new string('─', 60));
            string? sddl = share.Sddl;
            string? err = null;
            if (sddl is null) (_, sddl, err) = ShareService.GetShareSecurity(host, share.Name);
            if (err is not null) sb.AppendLine("  " + err + (err == SystemContext.Denied ? " (NetShareGetInfo 502 requiere administrador)" : ""));
            else if (sddl is null) sb.AppendLine("  Sin SD propio: permisos predeterminados (Todos: Leer).");
            else sb.Append(ShareService.DescribeShareSd(sddl));
            sb.AppendLine();
            sb.AppendLine("El acceso efectivo por red es la intersección de estos permisos y los NTFS de cada fichero.");
            return sb.ToString();
        });
        PermText.Text = text;
    }

    private async Task ShowIpcPipesAsync()
    {
        _root = _current = null;
        UpButton.IsEnabled = false;
        PathBox.Text = $@"\\{Host}\IPC$  →  named pipes";
        ShowError(null);
        var pipes = await Task.Run(() =>
        {
            try { return IpcInventory.Pipes(); } catch { return new List<IpcInventory.PipeEntry>(); }
        });
        Entries.ItemsSource = pipes.Select(p => new EntryVm
        {
            FullPath = @"\\.\pipe\" + p.Name, Name = p.Name, IsDir = false, Size = p.Instances,
        }).ToList();
        ItemCount.Text = $"{pipes.Count} pipes";
        PreviewImage.Visibility = Visibility.Collapsed;
        PreviewText.Text = "IPC$ no contiene ficheros: es la puerta por la que los clientes SMB abren named pipes (\\\\equipo\\pipe\\nombre) " +
                           "para hablar RPC con los servicios (srvsvc, lsarpc, samr, spoolss...).\n\nEn la lista se muestran los pipes de " +
                           "este equipo (la columna Tamaño es el número de instancias). Para probar si uno es accesible por red usa el comando " +
                           "\"Abrir un pipe a través de SMB\".";
        MetaText.Text = "";
    }

    // ---- navegación ---------------------------------------------------------------------------

    private async Task NavigateAsync(string path)
    {
        _cts?.Cancel();
        _cts = new CancellationTokenSource();
        var token = _cts.Token;
        _current = path;
        PathBox.Text = path;
        UpButton.IsEnabled = _root is not null && !string.Equals(path.TrimEnd('\\'), _root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
        ShowError(null);
        Entries.ItemsSource = null;
        ItemCount.Text = "Cargando…";

        bool viaSmb = path.StartsWith(@"\\", StringComparison.Ordinal);
        var flow = FlowBus.Begin("Explorador: " + System.IO.Path.GetFileName(path.TrimEnd('\\')));
        var steps = viaSmb ? ShareService.SmbPath(flow, _share?.Name ?? "") : new List<FlowStep> { flow.Step(Nodes.App, Nodes.Fs, "FindFirstFileEx (local)") };

        try
        {
            var items = await Task.Run(() =>
            {
                var opts = new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = 0 };
                return new DirectoryInfo(path).EnumerateFileSystemInfos("*", opts)
                    .Take(5000)
                    .Select(i => new EntryVm
                    {
                        FullPath = i.FullName, Name = i.Name, IsDir = i is DirectoryInfo,
                        Size = i is FileInfo f ? SafeLength(f) : 0, ModifiedTime = i.LastWriteTime,
                    })
                    .OrderByDescending(e => e.IsDir).ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
                    .ToList();
            }, token);
            if (token.IsCancellationRequested) return;
            ShareService.CloseAll(steps, true, false, $"{items.Count} entradas");
            Entries.ItemsSource = items;
            ItemCount.Text = $"{items.Count(i => i.IsDir)} carpetas · {items.Count(i => !i.IsDir)} ficheros";
        }
        catch (UnauthorizedAccessException ex)
        {
            ShareService.CloseAll(steps, false, true, ex.Message);
            ShowError("Acceso denegado. " + (viaSmb
                ? "Por SMB se aplican los permisos del recurso y los NTFS a un token de red; los recursos administrativos (C$, ADMIN$) necesitan un administrador sin filtrar por UAC."
                : "Tu token no tiene permiso NTFS de lectura en esta carpeta."));
            ItemCount.Text = "";
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or OperationCanceledException)
        {
            if (ex is OperationCanceledException) return;
            ShareService.CloseAll(steps, false, false, ex.Message);
            ShowError(ex.Message + (viaSmb ? "\n¿Están en marcha los servicios Servidor y Estación de trabajo?" : ""));
            ItemCount.Text = "";
        }
    }

    private async Task GoUpAsync()
    {
        if (_current is null || _root is null) return;
        string? parent = System.IO.Path.GetDirectoryName(_current.TrimEnd('\\'));
        if (parent is null || parent.Length < _root.TrimEnd('\\').Length) parent = _root;
        await NavigateAsync(parent);
    }

    private async Task OnEntryActivatedAsync(MouseButtonEventArgs e)
    {
        if (Entries.SelectedItem is EntryVm { IsDir: true } dir) await NavigateAsync(dir.FullPath);
    }

    private async Task OnEntrySelectedAsync()
    {
        if (Entries.SelectedItem is not EntryVm entry || entry.FullPath.StartsWith(@"\\.\pipe\", StringComparison.Ordinal)) return;
        _selectedFile = entry.IsDir ? null : entry;
        HashButton.IsEnabled = !entry.IsDir;
        await ShowDetailsAsync(entry);
    }

    // ---- detalle ------------------------------------------------------------------------------

    private async Task ShowDetailsAsync(EntryVm entry)
    {
        string path = entry.FullPath;
        PreviewImage.Visibility = Visibility.Collapsed;
        PreviewImage.Source = null;
        PreviewText.Visibility = Visibility.Visible;
        PreviewText.Text = "Cargando…";

        var (meta, perms) = await Task.Run(() => (Metadata(entry), Permissions(path)));
        MetaText.Text = meta;
        PermText.Text = perms;

        if (entry.IsDir)
        {
            PreviewText.Text = "Carpeta. Doble clic para abrirla.";
            return;
        }

        string ext = System.IO.Path.GetExtension(path);
        try
        {
            if (ImageInfo.ImageExt.Contains(ext) && entry.Size < 40 * 1024 * 1024)
            {
                // Se lee a memoria (también por SMB) y se decodifica a un tamaño razonable.
                byte[] data = await Task.Run(() => File.ReadAllBytes(path));
                var bmp = new BitmapImage();
                bmp.BeginInit();
                bmp.CacheOption = BitmapCacheOption.OnLoad;
                bmp.DecodePixelWidth = 900;
                bmp.StreamSource = new MemoryStream(data);
                bmp.EndInit();
                bmp.Freeze();
                PreviewImage.Source = bmp;
                PreviewImage.Visibility = Visibility.Visible;
                PreviewText.Visibility = Visibility.Collapsed;
            }
            else if (ImageInfo.TextExt.Contains(ext))
            {
                PreviewText.Text = await Task.Run(() => ReadText(path));
            }
            else
            {
                PreviewText.Text = "Vista hexadecimal (primeros 1024 bytes)\n\n" +
                                   await Task.Run(() => SmbProbe.HexDump(ReadHead(path, 1024), 1024));
            }
        }
        catch (Exception ex)
        {
            PreviewText.Visibility = Visibility.Visible;
            PreviewText.Text = "No se pudo previsualizar: " + ex.Message;
        }
    }

    private static string Metadata(EntryVm entry)
    {
        var sb = new StringBuilder();
        try
        {
            FileSystemInfo info = entry.IsDir ? new DirectoryInfo(entry.FullPath) : new FileInfo(entry.FullPath);
            info.Refresh();
            sb.AppendLine($"Nombre       : {info.Name}");
            sb.AppendLine($"Ruta         : {info.FullName}");
            sb.AppendLine($"Acceso       : {(info.FullName.StartsWith(@"\\") ? "SMB (redirector → servidor)" : "local")}");
            sb.AppendLine($"Tipo         : {entry.Kind}");
            if (info is FileInfo f)
            {
                sb.AppendLine($"Tamaño       : {CommandCatalog.FormatBytes((ulong)SafeLength(f))} ({SafeLength(f):N0} bytes)");
                var img = ImageInfo.TryRead(f.FullName);
                if (img is not null)
                    sb.AppendLine($"Imagen       : {img.Value.Format}" + (img.Value.Width > 0 ? $" · {img.Value.Width}×{img.Value.Height} px" : ""));
            }
            sb.AppendLine($"Creado       : {info.CreationTime:G}");
            sb.AppendLine($"Modificado   : {info.LastWriteTime:G}");
            sb.AppendLine($"Último acceso: {info.LastAccessTime:G}");
            sb.AppendLine($"Atributos    : {info.Attributes}");
        }
        catch (Exception ex) { sb.AppendLine("Error: " + ex.Message); }
        return sb.ToString();
    }

    private static string Permissions(string path)
    {
        var (sd, err) = ShareService.GetFileSecurity(path);
        var sb = new StringBuilder("PERMISOS NTFS (GetNamedSecurityInfo)\n" + new string('─', 60) + "\n");
        if (sd is null) sb.AppendLine("  " + err);
        else sb.Append(SecurityFormatter.Describe(sd, typeof(FileAccessRights)));
        return sb.ToString();
    }

    private static string ReadText(string path)
    {
        byte[] data = ReadHead(path, MaxPreviewBytes);
        string text = Encoding.UTF8.GetString(data);
        return data.Length >= MaxPreviewBytes ? text + "\n\n… (vista previa limitada a 256 KB)" : text;
    }

    private static byte[] ReadHead(string path, int max)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var buffer = new byte[Math.Min(max, Math.Max(0, fs.Length))];
        int read = 0;
        while (read < buffer.Length)
        {
            int n = fs.Read(buffer, read, buffer.Length - read);
            if (n == 0) break;
            read += n;
        }
        return read == buffer.Length ? buffer : buffer[..read];
    }

    private static long SafeLength(FileInfo f)
    {
        try { return f.Length; } catch { return 0; }
    }

    private async Task HashAsync()
    {
        if (_selectedFile is null) return;
        string path = _selectedFile.FullPath;
        HashButton.IsEnabled = false;
        try
        {
            string hash = await Task.Run(() => CommandCatalog.Sha256(path));
            MetaText.Text += $"SHA-256      : {hash}\n";
        }
        catch (Exception ex) { MetaText.Text += $"SHA-256      : error ({ex.Message})\n"; }
        finally { HashButton.IsEnabled = true; }
    }

    private void ShowError(string? message)
    {
        ErrorBox.Visibility = message is null ? Visibility.Collapsed : Visibility.Visible;
        ErrorText.Text = message ?? "";
    }

    // ---- laboratorio --------------------------------------------------------------------------

    private async Task LabAsync(bool create)
    {
        var cmd = CommandCatalog.Find(create ? "act.labcreate" : "act.labdelete")!;
        if (!SystemContext.IsAdmin)
        {
            ApplyHelper.OfferElevation(cmd.Title);
            return;
        }
        var dialog = new ConfirmWindow(cmd.Title, cmd.Description,
            new[] { new ConfirmItem(cmd.Title, cmd.Apis, cmd.Risk, cmd.Warning) }, applyText: create ? "Crear" : "Quitar")
        { Owner = Window.GetWindow(this) };
        if (dialog.ShowDialog() != true) return;
        var result = await Task.Run(() => CommandRunner.Run(cmd, new Dictionary<string, string>(), CancellationToken.None));
        MessageBox.Show(Window.GetWindow(this), result.Summary, cmd.Title, MessageBoxButton.OK,
            result.Success ? MessageBoxImage.Information : MessageBoxImage.Error);
        await LoadSharesAsync();
    }
}
