using System.ComponentModel;
using System.Windows;
using System.Windows.Media;
using IpcExplorer.Config;

namespace IpcExplorer.UI;

/// <summary>Modelo de vista de una tarjeta de ajuste: valor leído, valor editado y su presentación.</summary>
public sealed class SettingCardVm : INotifyPropertyChanged
{
    private string? _edit;

    public SettingCardVm(SettingDefinition def)
    {
        Def = def;
        State = SettingState.Unknown("Leyendo…");
    }

    public SettingDefinition Def { get; }
    public SettingState State { get; private set; }

    // ---- textos -------------------------------------------------------------------------------
    public string Name => Def.Name;
    public string Category => Def.Category;
    public string Description => Def.Description;
    public string Impact => Def.Impact;
    public bool HasImpact => Def.Impact.Length > 0;
    public string Backend => Def.Backend;
    public string EffectText => Def.Effect == ApplyEffect.Immediate ? "" : SettingDefinition.EffectText(Def.Effect);
    public bool HasEffect => Def.Effect != ApplyEffect.Immediate;
    public string? Note => State.Note;
    public bool HasNote => !string.IsNullOrWhiteSpace(State.Note);
    public bool PolicyManaged => State.PolicyManaged;
    public string DefaultText => Def.DefaultValue is null ? "" : "Predeterminado: " + Def.Label(Def.DefaultValue);

    // ---- estado actual ------------------------------------------------------------------------
    public bool Available => State.Available;
    public bool Known => State.Value is not null;
    public bool Editable => Available && Known;
    public string CurrentLabel => !Available ? "No disponible" : Def.Label(State.Value);
    public Risk CurrentRisk => Available ? Def.RiskOf(State.Value) : Risk.None;
    public Brush CurrentBrush => Brush(!Available || !Known ? "Muted" : CurrentRisk >= Risk.High ? "Bad" : CurrentRisk == Risk.Medium ? "Warn" : "Good");
    public string RiskHint => CurrentRisk >= Risk.High ? "Valor actual de riesgo" : "";

    // ---- tipo de editor -----------------------------------------------------------------------
    public bool IsToggle => Def.Kind == SettingKind.Toggle;
    public bool IsChoice => Def.Kind == SettingKind.Choice;
    public bool IsNumber => Def.Kind == SettingKind.Number;
    public bool IsList => Def.Kind == SettingKind.StringList;
    public IReadOnlyList<SettingOption> Options => Def.EffectiveOptions;
    public string RangeText => IsNumber ? $"{Def.Min}–{Def.Max} {Def.Unit}" : "";

    // ---- edición ------------------------------------------------------------------------------
    public string? EditValue
    {
        get => _edit;
        set
        {
            if (_edit == value) return;
            _edit = value;
            RaiseEdit();
        }
    }

    public bool ToggleValue
    {
        get => _edit == "true";
        set => EditValue = value ? "true" : "false";
    }

    public SettingOption? SelectedOption
    {
        get => Def.Option(_edit);
        set { if (value is not null) EditValue = value.Value; }
    }

    public string NumberText
    {
        get => _edit ?? "";
        set => EditValue = value.Trim();
    }

    public string ListText
    {
        get => (_edit ?? "").Replace("\n", "\r\n");
        set => EditValue = string.Join("\n", value.Replace("\r\n", "\n").Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0));
    }

    public bool IsPending => Editable && _edit is not null && !Same(_edit, State.Value);
    public Risk EditRisk => Def.RiskOf(_edit);
    public string? EditWarning => IsPending ? Def.WarningOf(_edit) : null;
    public bool HasEditWarning => !string.IsNullOrWhiteSpace(EditWarning);
    public Brush CardBorder => Brush(IsPending ? (EditRisk >= Risk.High ? "Bad" : "Accent") : "Line");

    /// <summary>Valida el valor editado; null si es correcto.</summary>
    public string? Validate()
    {
        if (!IsNumber || _edit is null) return null;
        if (!long.TryParse(_edit, out long n)) return $"{Name}: \"{_edit}\" no es un número";
        if (n < Def.Min || n > Def.Max) return $"{Name}: debe estar entre {Def.Min} y {Def.Max}";
        return null;
    }

    public string SearchText => $"{Name} {Description} {Backend} {Category} {CurrentLabel}";

    public void Update(SettingState state)
    {
        State = state;
        _edit = state.Value;
        Raise(null);
    }

    public void Reset()
    {
        _edit = State.Value;
        Raise(null);
    }

    private static bool Same(string? a, string? b) =>
        string.Equals((a ?? "").Trim(), (b ?? "").Trim(), StringComparison.OrdinalIgnoreCase);

    private static Brush Brush(string key) => (Brush)Application.Current.FindResource(key);

    private void RaiseEdit()
    {
        foreach (var p in new[] { nameof(EditValue), nameof(ToggleValue), nameof(SelectedOption), nameof(NumberText),
                                  nameof(ListText), nameof(IsPending), nameof(EditRisk), nameof(EditWarning),
                                  nameof(HasEditWarning), nameof(CardBorder) })
            Raise(p);
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    private void Raise(string? name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
