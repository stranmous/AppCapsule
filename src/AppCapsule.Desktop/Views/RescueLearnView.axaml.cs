using AppCapsule.Desktop.ViewModels;
using Avalonia.Controls;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;

namespace AppCapsule.Desktop.Views;

public sealed partial class RescueLearnView : UserControl
{
    public RescueLearnView()
    {
        InitializeComponent();
    }

    private async void CopyYaml_Click(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not RescueLearnViewModel vm)
        {
            return;
        }

        try
        {
            var clipboard = TopLevel.GetTopLevel(this)?.Clipboard;
            if (clipboard is not null)
            {
                await clipboard.SetTextAsync(vm.DraftYamlPreview).ConfigureAwait(false);
                vm.StatusMessage = "Copied draft YAML adapter to clipboard.";
                return;
            }
        }
        catch (Exception)
        {
            // Headless or restricted clipboard environments fall through safely.
        }

        vm.StatusMessage = "Clipboard unavailable on this host — select and copy YAML directly from the preview box.";
    }
}
