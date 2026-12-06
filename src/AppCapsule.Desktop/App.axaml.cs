using AppCapsule.Desktop.Services;
using AppCapsule.Desktop.ViewModels;
using AppCapsule.Desktop.Views;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;

namespace AppCapsule.Desktop;

public sealed partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            IDesktopPlatformBridge platformBridge = new CrossPlatformDesktopBridge();
            IDesktopVaultService vaultService = new DefaultDesktopVaultService(platformBridge: platformBridge);
            var mainVm = new MainWindowViewModel(vaultService, platformBridge);

            desktop.MainWindow = new MainWindow
            {
                DataContext = mainVm
            };
        }

        base.OnFrameworkInitializationCompleted();
    }
}
