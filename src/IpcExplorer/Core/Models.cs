using System.ComponentModel;

namespace IpcExplorer.Core;

/// <summary>Estado de una fila respecto al refresco anterior (para resaltar altas y bajas).</summary>
public enum RowState { Normal, Added, Removed }

/// <summary>Veredicto de tres estados usado por columnas tipo semáforo (p. ej. "acceso remoto").</summary>
public enum Verdict { None, Allowed, Denied, Unknown }

/// <summary>Definición de una columna de la rejilla. Cada proveedor declara las suyas.</summary>
public sealed record ColumnDef(string Header, double Width, bool IsVerdict = false);

/// <summary>
/// Fila genérica. Todos los proveedores devuelven el mismo tipo para que la pestaña,
/// el filtro, la ordenación y el resaltado de cambios sean un único código compartido.
/// </summary>
public sealed class IpcRow : INotifyPropertyChanged
{
    private string[] _cells;
    private RowState _state;
    private Verdict _verdict;
    private bool _accessDenied;

    public IpcRow(string key, params string[] cells)
    {
        Key = key;
        _cells = cells;
    }

    /// <summary>Identidad estable del elemento entre refrescos (nombre de pipe, 5-tupla del socket...).</summary>
    public string Key { get; }

    /// <summary>Texto de cada celda, en el mismo orden que <see cref="IIpcProvider.Columns"/>.</summary>
    public string[] Cells
    {
        get => _cells;
        private set { _cells = value; Raise(nameof(Cells)); }
    }

    public RowState State
    {
        get => _state;
        set { if (_state != value) { _state = value; Raise(nameof(State)); } }
    }

    public Verdict Verdict
    {
        get => _verdict;
        set { if (_verdict != value) { _verdict = value; Raise(nameof(Verdict)); } }
    }

    /// <summary>True si a la fila le falta información por permisos insuficientes.</summary>
    public bool AccessDenied
    {
        get => _accessDenied;
        set { if (_accessDenied != value) { _accessDenied = value; Raise(nameof(AccessDenied)); } }
    }

    /// <summary>Texto completo que se muestra al hacer doble clic.</summary>
    public string Detail { get; set; } = "";

    /// <summary>Copia los datos de una lectura más reciente. Devuelve true si algo visible cambió.</summary>
    public bool UpdateFrom(IpcRow fresh)
    {
        bool changed = !_cells.SequenceEqual(fresh._cells) || _verdict != fresh._verdict
                       || _accessDenied != fresh._accessDenied;
        Detail = fresh.Detail;
        if (changed)
        {
            Cells = fresh._cells;
            Verdict = fresh._verdict;
            AccessDenied = fresh._accessDenied;
        }
        return changed;
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    private void Raise(string name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

/// <summary>Nodo del panel de esqueleto (árbol SMB -> IPC$ -> pipes -> procesos).</summary>
public sealed class TreeNodeInfo
{
    public TreeNodeInfo(string text, Verdict verdict = Verdict.None, string? detail = null)
    {
        Text = text;
        Verdict = verdict;
        Detail = detail;
    }

    public string Text { get; }
    public Verdict Verdict { get; }
    public string? Detail { get; }
    public List<TreeNodeInfo> Children { get; } = new();

    public TreeNodeInfo Add(TreeNodeInfo child) { Children.Add(child); return child; }
}

/// <summary>Resultado de una lectura completa de un proveedor.</summary>
public sealed class ProviderSnapshot
{
    public List<IpcRow> Rows { get; } = new();
    /// <summary>Árbol opcional; si no es null la pestaña muestra el panel de esqueleto.</summary>
    public TreeNodeInfo? Tree { get; set; }
    /// <summary>Línea de estado (recuentos, avisos de permisos...).</summary>
    public string Status { get; set; } = "";
}

/// <summary>
/// Contrato de un proveedor de datos: una pestaña = un proveedor.
/// Para añadir una fase nueva basta con implementar esta interfaz y registrarla en MainWindow.
/// Collect() se invoca siempre desde un hilo de trabajo, nunca desde el hilo de UI.
/// </summary>
public interface IIpcProvider
{
    string Title { get; }
    IReadOnlyList<ColumnDef> Columns { get; }
    /// <summary>True si la pestaña debe reservar el panel lateral de árbol.</summary>
    bool HasTree { get; }
    ProviderSnapshot Collect(CancellationToken ct);
}

/// <summary>Ajustes de sesión compartidos (no se persisten en disco ni en el registro).</summary>
public static class Settings
{
    public static volatile bool Paused;
    /// <summary>Si es true, el proveedor de pipes abre (y cierra) un handle de cliente por pipe para leer dueño y DACL.</summary>
    public static volatile bool ProbePipes = true;
    private static double _interval = 3.0;
    public static double IntervalSeconds
    {
        get => Volatile.Read(ref _interval);
        set => Volatile.Write(ref _interval, Math.Clamp(value, 0.5, 3600));
    }
}
