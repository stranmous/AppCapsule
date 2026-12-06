using AppCapsule.Desktop.ViewModels;
using Avalonia.Controls;

namespace AppCapsule.Desktop.Views;

public sealed partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        Opened += OnWindowOpened;
    }

    private async void OnWindowOpened(object? sender, EventArgs e)
    {
        if (DataContext is MainWindowViewModel vm)
        {
            await vm.InitializeOnOpenedAsync().ConfigureAwait(false);
        }
    }
}
