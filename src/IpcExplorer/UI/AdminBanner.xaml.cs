using System.Windows;
using System.Windows.Controls;
using IpcExplorer.Core;

namespace IpcExplorer.UI;

/// <summary>Aviso que aparece en las pestañas que modifican el sistema si no somos administradores.</summary>
public partial class AdminBanner : UserControl
{
    public AdminBanner()
    {
        InitializeComponent();
        Visibility = SystemContext.IsAdmin ? Visibility.Collapsed : Visibility.Visible;
        RelaunchButton.Click += (_, _) => MainWindow.Instance.RelaunchAsAdmin();
    }

    public string Text
    {
        get => Message.Text;
        set => Message.Text = value;
    }
}
