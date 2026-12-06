using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// Base class for all AppCapsule Desktop MVVM view models with built-in busy state,
/// error banner surfacing, collapsible in-page guide toggle, and crash-safe async command execution.
/// </summary>
public abstract partial class ViewModelBase : ObservableObject
{
    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private string _statusMessage = string.Empty;

    [ObservableProperty]
    private string? _errorMessage;

    [ObservableProperty]
    private bool _showGuide = true;

    public bool HasError => !string.IsNullOrWhiteSpace(ErrorMessage);
    public string GuideToggleLabel => ShowGuide ? "Hide Guide" : "? Show Guide";

    partial void OnErrorMessageChanged(string? value) => OnPropertyChanged(nameof(HasError));
    partial void OnShowGuideChanged(bool value) => OnPropertyChanged(nameof(GuideToggleLabel));

    [RelayCommand]
    public void ToggleGuide() => ShowGuide = !ShowGuide;

    protected void ClearError() => ErrorMessage = null;

    protected void SetError(string message)
    {
        ErrorMessage = message;
        StatusMessage = $"Error: {message}";
    }

    /// <summary>
    /// Executes an async command action safely on the calling synchronization context,
    /// surfacing any unexpected exception into <see cref="ErrorMessage"/> and <see cref="StatusMessage"/>
    /// instead of crashing the UI.
    /// </summary>
    protected async Task RunSafeAsync(Func<CancellationToken, Task> action, CancellationToken ct)
    {
        IsBusy = true;
        ClearError();
        try
        {
            await action(ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            StatusMessage = "Operation canceled.";
        }
        catch (Exception ex)
        {
            SetError(ex.Message);
        }
        finally
        {
            IsBusy = false;
        }
    }
}
