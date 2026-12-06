using CommunityToolkit.Mvvm.ComponentModel;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// Base class for all AppCapsule Desktop MVVM view models.
/// </summary>
public abstract partial class ViewModelBase : ObservableObject
{
    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private string _statusMessage = string.Empty;
}
