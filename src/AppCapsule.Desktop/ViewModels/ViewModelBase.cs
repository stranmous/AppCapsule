using CommunityToolkit.Mvvm.ComponentModel;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// Base class for all AppCapsule Desktop MVVM view models with built-in busy state,
/// error banner surfacing, and crash-safe async command execution.
/// </summary>
public abstract partial class ViewModelBase : ObservableObject
{
    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private string _statusMessage = string.Empty;

    [ObservableProperty]
    private string? _errorMessage;

    public bool HasError => !string.IsNullOrWhiteSpace(ErrorMessage);

    partial void OnErrorMessageChanged(string? value) => OnPropertyChanged(nameof(HasError));

    protected void ClearError() => ErrorMessage = null;

    protected void SetError(string message)
    {
        ErrorMessage = message;
        StatusMessage = $"Error: {message}";
    }

    /// <summary>
    /// Executes an async command action safely, surfacing any unexpected exception into
    /// <see cref="ErrorMessage"/> and <see cref="StatusMessage"/> instead of crashing the UI.
    /// </summary>
    protected async Task RunSafeAsync(Func<CancellationToken, Task> action, CancellationToken ct)
    {
        IsBusy = true;
        ClearError();
        try
        {
            await action(ct).ConfigureAwait(false);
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
