using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Effects;
using System.Windows.Shapes;
using Path = System.Windows.Shapes.Path;
using System.Windows.Threading;
using IpcExplorer.Visualization;

namespace IpcExplorer.UI;

/// <summary>
/// Mapa de componentes de Windows que intervienen en SMB/IPC. Escucha <see cref="FlowBus"/> y
/// anima cada salto en el orden real en que la aplicación hace las llamadas: un pulso viaja por
/// la arista y la colorea (azul en curso, verde éxito, rojo denegado/error).
/// </summary>
public partial class FlowMapView : UserControl
{
    private const double NodeW = 160, NodeH = 58;

    private sealed record NodeDef(string Id, string Title, string Subtitle, double X, double Y, string Description, string[] Commands);

    private sealed class NodeVisual
    {
        public required NodeDef Def { get; init; }
        public required Border Box { get; init; }
        public required TextBlock Badge { get; init; }
        public required Ellipse Status { get; init; }
        public Point Center;
        public DateTime LastActive;
    }

    private sealed class EdgeVisual
    {
        public required string A { get; init; }
        public required string B { get; init; }
        public required Path Path { get; init; }
        public required TextBlock Label { get; init; }
        public bool Static { get; init; }
        public PathGeometry Forward = new();
        public PathGeometry Backward = new();
        public DateTime LastActive;
    }

    public sealed class TimelineItem
    {
        public required string TimeText { get; init; }
        public required string Operation { get; init; }
        public required string Hop { get; init; }
        public required string Label { get; init; }
        public required Brush Brush { get; init; }
        public required string From { get; init; }
        public required string To { get; init; }
    }

    // Capas (de arriba abajo) y nodos. Coordenadas del centro en un lienzo lógico de 1240×760.
    private static readonly (string Name, double Top, double Bottom)[] Layers =
    {
        ("RED", 18, 136), ("SMB", 148, 292), ("KERNEL · OBJETOS", 304, 446), ("SERVICIOS DEL SISTEMA", 458, 602), ("TU PROCESO", 614, 742),
    };

    private static readonly NodeDef[] Defs =
    {
        new(Nodes.Tcpip, "TCP/IP", "puertos 445 · 139", 560, 77,
            "Pila TCP/IP. SMB directo escucha en TCP 445; SMB sobre NetBIOS en 139 (si NetBIOS está activo). Los escucha el kernel (PID 4).",
            new[] { "net.ports", "ipc.listen" }),
        new(Nodes.Firewall, "Firewall", "reglas de compartición", 830, 77,
            "Firewall de Windows: los grupos \"Compartir archivos e impresoras\" y \"Detección de redes\" deciden si llegan conexiones entrantes.",
            new[] { "sys.firewall" }),

        new(Nodes.SmbClient, "Cliente SMB", "LanmanWorkstation · mrxsmb", 230, 220,
            "Redirector SMB (LanmanWorkstation + mrxsmb.sys sobre RDBSS). Todo acceso a \\\\equipo\\recurso, incluso a este mismo equipo, sale por aquí.",
            new[] { "sh.client", "sh.access" }),
        new(Nodes.SmbServer, "Servidor SMB", "LanmanServer · srv2.sys", 460, 220,
            "Servidor SMB: el servicio LanmanServer (aloja srvsvc) y los drivers srv2.sys/srvnet.sys en el kernel. Negocia dialecto, firma y cifrado.",
            new[] { "net.smb2", "net.smb1", "rpc.stats", "rpc.serverinfo" }),
        new(Nodes.Sessions, "Sesiones", "clientes conectados", 690, 220,
            "Sesiones SMB establecidas: cada cliente autenticado con su token de red, dialecto, firma y cifrado.",
            new[] { "srv.sessions", "srv.smbsessions", "srv.files" }),
        new(Nodes.Shares, "Recursos compartidos", "disco · impresoras · admin", 920, 220,
            "Recursos publicados por el servidor. Su acceso efectivo es la intersección de los permisos del recurso y los NTFS.",
            new[] { "sh.list", "sh.perm", "sh.dir" }),
        new(Nodes.Ipc, "IPC$", "pipes por red", 1140, 220,
            "Recurso especial sin ficheros: por él los clientes abren named pipes remotos (\\\\equipo\\pipe\\x) para hablar RPC con los servicios.",
            new[] { "ipc.pipesmb", "sec.netsim" }),

        new(Nodes.Srm, "Security Reference Monitor", "SeAccessCheck", 230, 375,
            "Componente del kernel que compara el token del llamante con el DACL de cada objeto (pipe, puerto, fichero) y concede o deniega.",
            new[] { "ipc.pipesd", "ipc.objsd", "sec.token" }),
        new(Nodes.Alpc, "ALPC · Object Manager", "\\RPC Control", 520, 375,
            "Puertos ALPC (comunicación local de alto rendimiento) y espacio de nombres del kernel. Los servidores RPC locales publican aquí sus endpoints.",
            new[] { "ipc.alpc", "ipc.objdir" }),
        new(Nodes.Pipes, "Named pipes (NPFS)", "\\Device\\NamedPipe", 820, 375,
            "npfs.sys, el sistema de ficheros de los named pipes. Locales (\\\\.\\pipe\\x) o remotos a través de IPC$.",
            new[] { "ipc.pipes", "ipc.pipesd", "ipc.pipewait" }),
        new(Nodes.Fs, "Sistema de ficheros", "NTFS", 1100, 375,
            "El sistema de ficheros que hay detrás de los recursos de disco. Aplica sus propios permisos (DACL NTFS).",
            new[] { "sh.ntfs", "sh.meta" }),

        new(Nodes.Lsass, "LSA (lsass.exe)", "NTLM · Kerberos · política", 230, 530,
            "Autentica a los clientes SMB, crea su token de red (logon tipo 3) y aplica la política de acceso anónimo y de NTLM.",
            new[] { "sec.sids", "sec.anon" }),
        new(Nodes.Rpc, "RPC · epmapper", "RpcSs", 460, 530,
            "Runtime RPC y endpoint mapper: traduce cada interfaz (UUID) al endpoint donde escucha (ALPC, pipe o TCP).",
            new[] { "rpc.epm", "rpc.transports" }),
        new(Nodes.Scm, "Service Control Manager", "services.exe", 690, 530,
            "Arranca, detiene y configura servicios y drivers (LanmanServer, LanmanWorkstation, srv2, mrxsmb...).",
            new[] { "sys.services", "act.restartsrv" }),
        new(Nodes.Registry, "Registro", "HKLM\\SYSTEM", 920, 530,
            "Configuration Manager. Guarda LanmanServer\\Parameters, Lsa, MSV1_0, NetBT y las directivas de grupo.",
            new[] { "sec.anon" }),
        new(Nodes.Wmi, "PowerShell · CIM · DISM", "SmbShare · NetSecurity", 1140, 530,
            "Módulos de administración: Set-SmbServerConfiguration, Set-SmbClientConfiguration, reglas de firewall y características opcionales.",
            new[] { "sys.serverconfig", "sys.clientconfig" }),

        new(Nodes.App, "IPC Explorer V2", "tu proceso · tu token", 690, 678,
            "Este proceso. Todas las operaciones salen de aquí con tu token de acceso (elevado o no).",
            new[] { "sec.token" }),
    };

    /// <summary>Relaciones de arquitectura (se dibujan tenues siempre).</summary>
    private static readonly (string, string)[] StaticEdges =
    {
        (Nodes.App, Nodes.SmbClient), (Nodes.App, Nodes.Pipes), (Nodes.App, Nodes.Alpc), (Nodes.App, Nodes.Rpc),
        (Nodes.App, Nodes.Scm), (Nodes.App, Nodes.Registry), (Nodes.App, Nodes.Wmi), (Nodes.App, Nodes.Srm),
        (Nodes.SmbClient, Nodes.Tcpip), (Nodes.Tcpip, Nodes.SmbServer), (Nodes.Firewall, Nodes.Tcpip),
        (Nodes.SmbServer, Nodes.Sessions), (Nodes.SmbServer, Nodes.Shares), (Nodes.Shares, Nodes.Ipc),
        (Nodes.Ipc, Nodes.Pipes), (Nodes.Shares, Nodes.Fs), (Nodes.SmbServer, Nodes.Lsass),
        (Nodes.Rpc, Nodes.Alpc), (Nodes.Rpc, Nodes.Pipes), (Nodes.Scm, Nodes.SmbServer), (Nodes.Scm, Nodes.SmbClient),
        (Nodes.Wmi, Nodes.SmbServer), (Nodes.Wmi, Nodes.SmbClient), (Nodes.Wmi, Nodes.Firewall),
        (Nodes.Registry, Nodes.SmbServer), (Nodes.Registry, Nodes.Lsass),
        (Nodes.Pipes, Nodes.Srm), (Nodes.Alpc, Nodes.Srm), (Nodes.Fs, Nodes.Srm), (Nodes.Lsass, Nodes.Srm),
    };

    private readonly Dictionary<string, NodeVisual> _nodes = new();
    private readonly Dictionary<string, EdgeVisual> _edges = new();
    private readonly Queue<FlowEvent> _queue = new();
    private readonly ObservableCollection<TimelineItem> _timeline = new();
    private readonly DispatcherTimer _pump;
    private readonly DispatcherTimer _fade;
    private NodeVisual? _selected;
    private NodeVisual? _dragging;
    private Point _dragStart;
    private bool _dragMoved;

    public event Action<string>? CommandRequested;

    public FlowMapView(bool compact)
    {
        InitializeComponent();
        if (compact)
        {
            DetailColumn.Width = new GridLength(0);
            DetailPanel.Visibility = Visibility.Collapsed;
            TimelineRow.Height = new GridLength(150);
            TitleText.Text = "Flujo en vivo";
        }
        Timeline.ItemsSource = _timeline;
        BuildMap();

        _pump = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(SpeedSlider.Value) };
        _pump.Tick += (_, _) => Pump();
        _fade = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(600) };
        _fade.Tick += (_, _) => FadeIdle();
        SpeedSlider.ValueChanged += (_, _) => _pump.Interval = TimeSpan.FromMilliseconds(SpeedSlider.Value);
        ClearButton.Click += (_, _) => Clear();
        ResetLayoutButton.Click += (_, _) => ResetLayout();
        DemoButton.Click += (_, _) => PlayDemo();
        ArchBox.Checked += (_, _) => ApplyArchVisibility();
        ArchBox.Unchecked += (_, _) => ApplyArchVisibility();

        Loaded += (_, _) =>
        {
            FlowBus.Published += OnPublished;
            FlowBus.NodeInfo += OnNodeInfo;
            _pump.Start();
            _fade.Start();
        };
        Unloaded += (_, _) =>
        {
            FlowBus.Published -= OnPublished;
            FlowBus.NodeInfo -= OnNodeInfo;
            _pump.Stop();
            _fade.Stop();
        };
    }

    // ---- construcción -------------------------------------------------------------------------

    private void BuildMap()
    {
        MapCanvas.Children.Clear();
        _nodes.Clear();
        _edges.Clear();

        foreach (var (name, top, bottom) in Layers)
        {
            var band = new Rectangle
            {
                Width = 1220, Height = bottom - top, RadiusX = 8, RadiusY = 8,
                Fill = new SolidColorBrush(Color.FromArgb(0x10, 0xFF, 0xFF, 0xFF)),
                Stroke = new SolidColorBrush(Color.FromArgb(0x18, 0xFF, 0xFF, 0xFF)),
            };
            Canvas.SetLeft(band, 10);
            Canvas.SetTop(band, top);
            Panel.SetZIndex(band, -10);
            MapCanvas.Children.Add(band);
            var label = new TextBlock
            {
                Text = name, FontSize = 10.5, FontWeight = FontWeights.SemiBold,
                Foreground = new SolidColorBrush(Color.FromArgb(0x70, 0xE4, 0xE9, 0xF0)),
                Width = 110, TextWrapping = TextWrapping.Wrap,
            };
            Canvas.SetLeft(label, 22);
            Canvas.SetTop(label, top + 10);
            Panel.SetZIndex(label, -9);
            MapCanvas.Children.Add(label);
        }

        foreach (var d in Defs) AddNode(d);
        foreach (var (a, b) in StaticEdges) GetEdge(a, b, isStatic: true);
        ApplyArchVisibility();
    }

    private void AddNode(NodeDef d)
    {
        var status = new Ellipse { Width = 8, Height = 8, Fill = Res("Line"), VerticalAlignment = VerticalAlignment.Top };
        var badge = new TextBlock { FontSize = 10.5, Foreground = Res("Accent"), FontWeight = FontWeights.SemiBold, Margin = new Thickness(6, 0, 0, 0) };
        var header = new DockPanel();
        DockPanel.SetDock(status, Dock.Right);
        DockPanel.SetDock(badge, Dock.Right);
        header.Children.Add(status);
        header.Children.Add(badge);
        header.Children.Add(new TextBlock { Text = d.Title, FontWeight = FontWeights.SemiBold, FontSize = 12.5, Foreground = Res("Text"), TextTrimming = TextTrimming.CharacterEllipsis });

        var content = new StackPanel();
        content.Children.Add(header);
        content.Children.Add(new TextBlock
        {
            Text = d.Subtitle, FontSize = 10.5, Foreground = Res("Muted"), Margin = new Thickness(0, 3, 0, 0),
            FontFamily = (FontFamily)FindResource("Mono"), TextTrimming = TextTrimming.CharacterEllipsis,
        });

        var box = new Border
        {
            Width = NodeW, Height = NodeH, CornerRadius = new CornerRadius(7), Padding = new Thickness(10, 8, 10, 8),
            Background = Res("Panel"), BorderBrush = Res("Line"), BorderThickness = new Thickness(1.5),
            Child = content, Cursor = Cursors.Hand, ToolTip = d.Description,
            // Sombra para dar profundidad a las cajas sobre las capas.
            Effect = new DropShadowEffect { BlurRadius = 14, ShadowDepth = 3, Opacity = 0.55, Color = Colors.Black },
        };
        Panel.SetZIndex(box, 10);
        MapCanvas.Children.Add(box);

        var node = new NodeVisual { Def = d, Box = box, Badge = badge, Status = status, Center = new Point(d.X, d.Y) };
        _nodes[d.Id] = node;
        Place(node);

        box.MouseLeftButtonDown += (_, e) =>
        {
            _dragging = node;
            _dragStart = e.GetPosition(MapCanvas);
            _dragMoved = false;
            box.CaptureMouse();
            e.Handled = true;
        };
        box.MouseMove += (_, e) =>
        {
            if (_dragging != node || e.LeftButton != MouseButtonState.Pressed) return;
            var p = e.GetPosition(MapCanvas);
            if (!_dragMoved && (p - _dragStart).Length < 4) return;
            _dragMoved = true;
            node.Center = new Point(Math.Clamp(p.X, NodeW / 2, 1240 - NodeW / 2), Math.Clamp(p.Y, NodeH / 2, 760 - NodeH / 2));
            Place(node);
            foreach (var edge in _edges.Values.Where(x => x.A == node.Def.Id || x.B == node.Def.Id)) UpdateGeometry(edge);
        };
        box.MouseLeftButtonUp += (_, _) =>
        {
            box.ReleaseMouseCapture();
            if (!_dragMoved) Select(node);
            _dragging = null;
        };
    }

    private static void Place(NodeVisual n)
    {
        Canvas.SetLeft(n.Box, n.Center.X - NodeW / 2);
        Canvas.SetTop(n.Box, n.Center.Y - NodeH / 2);
    }

    private EdgeVisual GetEdge(string a, string b, bool isStatic = false)
    {
        string key = string.CompareOrdinal(a, b) < 0 ? a + "|" + b : b + "|" + a;
        if (_edges.TryGetValue(key, out var e)) return e;

        var path = new Path
        {
            Stroke = Res(isStatic ? "Line" : "PanelHi"),
            StrokeThickness = isStatic ? 1.4 : 1,
            StrokeDashArray = isStatic ? null : new DoubleCollection { 3, 3 },
            IsHitTestVisible = false,
        };
        var label = new TextBlock
        {
            FontSize = 10, Foreground = Res("Text"), Background = new SolidColorBrush(Color.FromArgb(0xD0, 0x12, 0x16, 0x1D)),
            Padding = new Thickness(4, 1, 4, 1), Opacity = 0, IsHitTestVisible = false, MaxWidth = 220,
            TextTrimming = TextTrimming.CharacterEllipsis,
        };
        Panel.SetZIndex(path, 0);
        Panel.SetZIndex(label, 20);
        MapCanvas.Children.Add(path);
        MapCanvas.Children.Add(label);

        // A es el extremo "menor": Forward va de A a B y Backward de B a A.
        string first = string.CompareOrdinal(a, b) < 0 ? a : b;
        string second = first == a ? b : a;
        e = new EdgeVisual { A = first, B = second, Path = path, Label = label, Static = isStatic };
        _edges[key] = e;
        UpdateGeometry(e);
        return e;
    }

    /// <summary>Curva cuadrática entre los centros, con el punto de control desplazado en perpendicular.</summary>
    private void UpdateGeometry(EdgeVisual e)
    {
        if (!_nodes.TryGetValue(e.A, out var na) || !_nodes.TryGetValue(e.B, out var nb)) return;
        Point p1 = na.Center, p2 = nb.Center;
        var mid = new Point((p1.X + p2.X) / 2, (p1.Y + p2.Y) / 2);
        var d = p2 - p1;
        var normal = d.Length < 1 ? new Vector(0, 0) : new Vector(-d.Y, d.X) / d.Length;
        var control = mid + normal * Math.Min(60, d.Length * 0.12);

        e.Forward = Quad(p1, control, p2);
        e.Backward = Quad(p2, control, p1);
        e.Path.Data = e.Forward;
        var labelAt = new Point(0.25 * p1.X + 0.5 * control.X + 0.25 * p2.X, 0.25 * p1.Y + 0.5 * control.Y + 0.25 * p2.Y);
        Canvas.SetLeft(e.Label, labelAt.X - 60);
        Canvas.SetTop(e.Label, labelAt.Y - 9);
    }

    private static PathGeometry Quad(Point start, Point control, Point end)
    {
        var figure = new PathFigure { StartPoint = start, IsClosed = false };
        figure.Segments.Add(new QuadraticBezierSegment(control, end, true));
        var g = new PathGeometry();
        g.Figures.Add(figure);
        return g;
    }

    // ---- eventos ------------------------------------------------------------------------------

    private void OnPublished(FlowEvent e) => Dispatcher.BeginInvoke(() =>
    {
        _queue.Enqueue(e);
        _timeline.Insert(0, new TimelineItem
        {
            TimeText = e.Time.ToString("HH:mm:ss.fff"),
            Operation = e.OperationName,
            Hop = $"{Title(e.From)} → {Title(e.To)}",
            Label = e.Label + (string.IsNullOrEmpty(e.Detail) ? "" : " · " + e.Detail),
            Brush = StatusBrush(e.Status),
            From = e.From,
            To = e.To,
        });
        while (_timeline.Count > 400) _timeline.RemoveAt(_timeline.Count - 1);
        UpdateNarration(e);
    });

    private void OnNodeInfo(NodeInfoEvent e) => Dispatcher.BeginInvoke(() =>
    {
        if (!_nodes.TryGetValue(e.Node, out var n)) return;
        n.Badge.Text = e.Badge;
        n.Badge.Foreground = StatusBrush(e.Status == FlowStatus.Info ? FlowStatus.Success : e.Status);
        if (_selected == n) ShowDetails(n);
    });

    /// <summary>Consume la cola a ritmo legible; si se acumula, acelera para no quedarse atrás.</summary>
    private void Pump()
    {
        if (PauseBox.IsChecked == true || _queue.Count == 0) return;
        int batch = _queue.Count > 60 ? 6 : _queue.Count > 20 ? 3 : 1;
        for (int i = 0; i < batch && _queue.Count > 0; i++) Animate(_queue.Dequeue());
    }

    private void Animate(FlowEvent e)
    {
        if (!_nodes.ContainsKey(e.From) || !_nodes.ContainsKey(e.To) || e.From == e.To) return;
        var edge = GetEdge(e.From, e.To);
        var brush = StatusBrush(e.Status);

        edge.Path.Stroke = brush;
        edge.Path.StrokeThickness = 3;
        edge.Path.StrokeDashArray = e.Status == FlowStatus.Running ? new DoubleCollection { 4, 2 } : null;
        edge.LastActive = DateTime.Now;
        edge.Path.Visibility = Visibility.Visible;
        edge.Label.Text = e.Label;
        edge.Label.Foreground = brush;
        edge.Label.Opacity = 1;

        foreach (var id in new[] { e.From, e.To })
        {
            var n = _nodes[id];
            n.Box.BorderBrush = brush;
            n.LastActive = DateTime.Now;
        }
        if (e.Status != FlowStatus.Running)
        {
            // El resultado queda marcado en el nodo de destino de la respuesta (el que origina la llamada).
            _nodes[e.To].Status.Fill = brush;
            _nodes[e.From].Status.Fill = brush;
        }

        // Pulso que recorre la arista en el sentido del salto.
        var dot = new Ellipse
        {
            Width = 11, Height = 11, Fill = brush, IsHitTestVisible = false,
            Effect = new DropShadowEffect { BlurRadius = 12, ShadowDepth = 0, Color = ((SolidColorBrush)brush).Color, Opacity = 0.9 },
        };
        Canvas.SetLeft(dot, -5.5);
        Canvas.SetTop(dot, -5.5);
        Panel.SetZIndex(dot, 15);
        var transform = new MatrixTransform();
        dot.RenderTransform = transform;
        MapCanvas.Children.Add(dot);
        var geometry = e.From == edge.A ? edge.Forward : edge.Backward;
        var anim = new MatrixAnimationUsingPath
        {
            PathGeometry = geometry,
            Duration = TimeSpan.FromMilliseconds(Math.Max(250, SpeedSlider.Value * 1.8)),
            AccelerationRatio = 0.2,
            DecelerationRatio = 0.3,
        };
        anim.Completed += (_, _) => MapCanvas.Children.Remove(dot);
        transform.BeginAnimation(MatrixTransform.MatrixProperty, anim);

        if (_selected is not null && (_selected.Def.Id == e.From || _selected.Def.Id == e.To)) ShowDetails(_selected);
    }

    /// <summary>Las aristas y nodos vuelven a su aspecto de reposo unos segundos después de su último uso.</summary>
    private void FadeIdle()
    {
        var now = DateTime.Now;
        foreach (var e in _edges.Values)
        {
            if (e.LastActive == default || (now - e.LastActive).TotalSeconds < 4) continue;
            e.Path.Stroke = Res(e.Static ? "Line" : "PanelHi");
            e.Path.StrokeThickness = e.Static ? 1.4 : 1;
            e.Path.StrokeDashArray = e.Static ? null : new DoubleCollection { 3, 3 };
            e.Label.Opacity = 0;
            e.LastActive = default;
            if (e.Static && !ShowArch) e.Path.Visibility = Visibility.Collapsed;
        }
        foreach (var n in _nodes.Values)
        {
            if (n.LastActive == default || (now - n.LastActive).TotalSeconds < 4) continue;
            n.Box.BorderBrush = Res(n == _selected ? "Accent" : "Line");
            n.LastActive = default;
        }
    }

    // ---- detalle, limpieza --------------------------------------------------------------------

    private void Select(NodeVisual node)
    {
        if (_selected is not null) _selected.Box.BorderBrush = Res("Line");
        _selected = node;
        node.Box.BorderBrush = Res("Accent");
        ShowDetails(node);
    }

    private void ShowDetails(NodeVisual node)
    {
        if (DetailPanel.Visibility != Visibility.Visible) return;
        NodeTitle.Text = node.Def.Title;
        NodeSubtitle.Text = node.Def.Subtitle;
        NodeDescription.Text = node.Def.Description;
        NodeBadge.Text = node.Badge.Text.Length > 0 ? "Último dato: " + node.Badge.Text : "";

        NodeCommands.Children.Clear();
        foreach (var id in node.Def.Commands)
        {
            var cmd = Commands.CommandCatalog.Find(id);
            if (cmd is null) continue;
            var button = new Button
            {
                Content = cmd.Title, HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 0, 0, 6), Tag = id,
            };
            button.Click += (_, _) => CommandRequested?.Invoke(id);
            NodeCommands.Children.Add(button);
        }

        var recent = _timeline.Where(t => t.From == node.Def.Id || t.To == node.Def.Id).Take(14)
            .Select(t => $"{t.TimeText}  {t.Hop}\n           {t.Label}");
        NodeActivity.Text = string.Join("\n", recent);
        if (NodeActivity.Text.Length == 0) NodeActivity.Text = "Sin actividad todavía.";
    }

    private void Clear()
    {
        _queue.Clear();
        _timeline.Clear();
        foreach (var n in _nodes.Values)
        {
            n.Status.Fill = Res("Line");
            n.Badge.Text = "";
            n.Box.BorderBrush = Res(n == _selected ? "Accent" : "Line");
        }
        foreach (var e in _edges.Values) e.LastActive = DateTime.Now.AddSeconds(-10);
        FadeIdle();
    }

    private void ResetLayout()
    {
        foreach (var n in _nodes.Values)
        {
            n.Center = new Point(n.Def.X, n.Def.Y);
            Place(n);
        }
        foreach (var e in _edges.Values) UpdateGeometry(e);
    }

    // ---- narración, arquitectura, demostración -----------------------------------------------

    private bool ShowArch => ArchBox?.IsChecked == true;

    /// <summary>Muestra u oculta la maraña de aristas de arquitectura (tenues). Por defecto ocultas.</summary>
    private void ApplyArchVisibility()
    {
        foreach (var e in _edges.Values)
        {
            if (!e.Static) continue;
            e.Path.Visibility = ShowArch ? Visibility.Visible : Visibility.Collapsed;
            if (!ShowArch) e.Label.Opacity = 0;
        }
    }

    /// <summary>Traduce el último salto a una frase clara en la barra de narración.</summary>
    private void UpdateNarration(FlowEvent e)
    {
        var brush = StatusBrush(e.Status);
        (string icon, string verb) = e.Status switch
        {
            FlowStatus.Running => ("\u27F3", "en curso"),
            FlowStatus.Success => ("\u2713", "permitido / éxito"),
            FlowStatus.Denied  => ("\u26D4", "denegado"),
            FlowStatus.Error   => ("\u2715", "error"),
            _ => ("\u2022", "información"),
        };
        NarrationIcon.Text = icon;
        NarrationIcon.Foreground = brush;
        NarrationChip.BorderBrush = brush;
        NarrationChip.BorderThickness = new Thickness(1.5);
        string detail = string.IsNullOrEmpty(e.Detail) ? "" : " — " + e.Detail;
        NarrationText.Text = $"{Title(e.From)}  →  {Title(e.To)} : {e.Label}{detail}";
        NarrationText.Foreground = brush;
        NarrationSub.Text = $"{verb} · {e.OperationName}";
    }

    /// <summary>Reproduce dos operaciones de ejemplo para que se vea cómo se lee el mapa.</summary>
    private void PlayDemo()
    {
        PauseBox.IsChecked = false;
        var op1 = Guid.NewGuid();
        var op2 = Guid.NewGuid();
        void Ev(Guid op, string name, string from, string to, FlowStatus st, string label, string? detail = null)
            => OnPublished(new FlowEvent(op, name, DateTime.Now, from, to, st, label, detail));

        const string n1 = "Ejemplo · activar firma SMB obligatoria";
        Ev(op1, n1, Nodes.App, Nodes.Wmi, FlowStatus.Running, "Set-SmbServerConfiguration -RequireSecuritySignature $true");
        Ev(op1, n1, Nodes.Wmi, Nodes.App, FlowStatus.Success, "cmdlet aceptado");
        Ev(op1, n1, Nodes.Wmi, Nodes.SmbServer, FlowStatus.Running, "aplicar: firma obligatoria = sí");
        Ev(op1, n1, Nodes.SmbServer, Nodes.Wmi, FlowStatus.Success, "el servidor exigirá firma a los clientes");

        const string n2 = "Ejemplo · abrir \\\\este-equipo\\C$";
        Ev(op2, n2, Nodes.App, Nodes.SmbClient, FlowStatus.Running, "abrir \\\\127.0.0.1\\C$");
        Ev(op2, n2, Nodes.SmbClient, Nodes.Tcpip, FlowStatus.Running, "conectar a TCP 445");
        Ev(op2, n2, Nodes.Tcpip, Nodes.SmbServer, FlowStatus.Running, "negociar dialecto SMB 3.1.1");
        Ev(op2, n2, Nodes.SmbServer, Nodes.Lsass, FlowStatus.Running, "autenticar (inicio de sesión de red)");
        Ev(op2, n2, Nodes.Lsass, Nodes.SmbServer, FlowStatus.Success, "token de red creado");
        Ev(op2, n2, Nodes.SmbServer, Nodes.Srm, FlowStatus.Running, "SeAccessCheck sobre el recurso C$");
        Ev(op2, n2, Nodes.Srm, Nodes.SmbServer, FlowStatus.Denied, "sin privilegios de administrador", "STATUS_ACCESS_DENIED");
        Ev(op2, n2, Nodes.SmbServer, Nodes.SmbClient, FlowStatus.Denied, "acceso denegado (0xC0000022)");
    }

    private string Title(string id) => _nodes.TryGetValue(id, out var n) ? n.Def.Title : id;

    private Brush StatusBrush(FlowStatus s) => Res(s switch
    {
        FlowStatus.Running or FlowStatus.Info => "Info",
        FlowStatus.Success => "Good",
        _ => "Bad",
    });

    private static Brush Res(string key) => (Brush)Application.Current.FindResource(key);
}
