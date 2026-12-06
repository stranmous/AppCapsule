using System.Buffers.Binary;
using System.IO.Compression;
using AppCapsule.Core.Vault;
using AppCapsule.Desktop.Services;
using AppCapsule.Desktop.ViewModels;
using AppCapsule.Desktop.Views;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
#if APPCAPSULE_WINDOWS
using AppCapsule.Desktop.Platform.Windows;
#endif

namespace AppCapsule.Desktop;

public sealed partial class App : Application
{
#if APPCAPSULE_WINDOWS
    private DispatcherTimer? _trayDriftTimer;
    private TrayIcon? _trayIcon;
#endif

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var vaultPaths = ResolveVaultPaths(desktop.Args);
#if APPCAPSULE_WINDOWS
            IDesktopPlatformBridge platformBridge = new WindowsDesktopPlatformBridge(vaultPaths: vaultPaths);
#else
            IDesktopPlatformBridge platformBridge = new CrossPlatformDesktopBridge();
#endif
            IDesktopVaultService vaultService = new DefaultDesktopVaultService(vaultPaths: vaultPaths, platformBridge: platformBridge);
            var mainVm = new MainWindowViewModel(vaultService, platformBridge);

            desktop.MainWindow = new MainWindow
            {
                DataContext = mainVm
            };

#if APPCAPSULE_WINDOWS
            InitializeTrayDriftMonitor(desktop, mainVm, platformBridge);
#endif
        }

        base.OnFrameworkInitializationCompleted();
    }

    private static VaultPaths? ResolveVaultPaths(string[]? args)
    {
        if (args is null || args.Length == 0)
        {
            return null;
        }

        for (var i = 0; i < args.Length; i++)
        {
            if (string.Equals(args[i], "--vault", StringComparison.OrdinalIgnoreCase) &&
                i + 1 < args.Length &&
                !string.IsNullOrWhiteSpace(args[i + 1]))
            {
                return new VaultPaths(args[i + 1]);
            }

            if (args[i].StartsWith("--vault=", StringComparison.OrdinalIgnoreCase))
            {
                var value = args[i]["--vault=".Length..];
                if (!string.IsNullOrWhiteSpace(value))
                {
                    return new VaultPaths(value);
                }
            }
        }

        return null;
    }

#if APPCAPSULE_WINDOWS
    private void InitializeTrayDriftMonitor(
        IClassicDesktopStyleApplicationLifetime desktop,
        MainWindowViewModel mainVm,
        IDesktopPlatformBridge platformBridge)
    {
        var menu = new NativeMenu();

        var openItem = new NativeMenuItem("Open AppCapsule");
        openItem.Click += (_, _) =>
        {
            if (desktop.MainWindow is { } window)
            {
                window.Show();
                if (window.WindowState == WindowState.Minimized)
                {
                    window.WindowState = WindowState.Normal;
                }

                window.Activate();
            }
        };
        menu.Items.Add(openItem);

        var checkDriftItem = new NativeMenuItem("Check Drift Now");
        checkDriftItem.Click += async (_, _) => await RefreshTrayDriftAsync(platformBridge, mainVm).ConfigureAwait(true);
        menu.Items.Add(checkDriftItem);

        menu.Items.Add(new NativeMenuItemSeparator());

        var exitItem = new NativeMenuItem("Exit");
        exitItem.Click += (_, _) => desktop.Shutdown();
        menu.Items.Add(exitItem);

        using var iconStream = new MemoryStream(BuildEmbeddedBadgePng());
        _trayIcon = new TrayIcon
        {
            Icon = new WindowIcon(iconStream),
            ToolTipText = "AppCapsule — Drift monitor ready",
            IsVisible = true,
            Menu = menu
        };
        _trayIcon.Clicked += (_, _) =>
        {
            if (desktop.MainWindow is { } window)
            {
                window.Show();
                window.Activate();
            }
        };

        TrayIcon.SetIcons(this, [_trayIcon]);

        _trayDriftTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromMinutes(15)
        };
        _trayDriftTimer.Tick += async (_, _) => await RefreshTrayDriftAsync(platformBridge, mainVm).ConfigureAwait(true);
        _trayDriftTimer.Start();

        _ = RefreshTrayDriftAsync(platformBridge, mainVm);

        desktop.Exit += (_, _) =>
        {
            _trayDriftTimer?.Stop();
            _trayDriftTimer = null;
            if (_trayIcon is not null)
            {
                _trayIcon.IsVisible = false;
                _trayIcon.Dispose();
                _trayIcon = null;
            }
        };
    }

    private async Task RefreshTrayDriftAsync(IDesktopPlatformBridge platformBridge, MainWindowViewModel mainVm)
    {
        try
        {
            var status = await Task.Run(() => platformBridge.GetTrayDriftStatusAsync()).ConfigureAwait(false);
            Dispatcher.UIThread.Post(() =>
            {
                if (_trayIcon is not null)
                {
                    _trayIcon.ToolTipText = $"AppCapsule — {status.SummaryText}";
                }

                mainVm.Dashboard.DriftChangeCount = status.MeaningfulChangeCount;
                mainVm.Dashboard.HasDrift = status.MeaningfulChangeCount > 0;
                mainVm.Dashboard.DriftBadgeText = status.SummaryText;
            });
        }
        catch
        {
            // Keep tray monitor resilient against transient background I/O contention.
        }
    }

    private static byte[] BuildEmbeddedBadgePng()
    {
        const int size = 16;
        var rawScanlines = new byte[size * (1 + size * 4)];
        for (var y = 0; y < size; y++)
        {
            var rowStart = y * (1 + size * 4);
            rawScanlines[rowStart] = 0; // None filter
            for (var x = 0; x < size; x++)
            {
                var pixelOffset = rowStart + 1 + x * 4;
                var border = x == 0 || y == 0 || x == size - 1 || y == size - 1;
                rawScanlines[pixelOffset] = border ? (byte)0x0F : (byte)0x14;
                rawScanlines[pixelOffset + 1] = border ? (byte)0x76 : (byte)0xB8;
                rawScanlines[pixelOffset + 2] = border ? (byte)0x6E : (byte)0xA6;
                rawScanlines[pixelOffset + 3] = 0xFF;
            }
        }

        using var compressed = new MemoryStream();
        using (var zlib = new ZLibStream(compressed, CompressionLevel.Optimal, leaveOpen: true))
        {
            zlib.Write(rawScanlines, 0, rawScanlines.Length);
        }

        var ihdr = new byte[13];
        BinaryPrimitives.WriteInt32BigEndian(ihdr.AsSpan(0, 4), size);
        BinaryPrimitives.WriteInt32BigEndian(ihdr.AsSpan(4, 4), size);
        ihdr[8] = 8; // 8-bit
        ihdr[9] = 6; // RGBA

        using var png = new MemoryStream();
        png.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
        WritePngChunk(png, "IHDR"u8, ihdr);
        WritePngChunk(png, "IDAT"u8, compressed.ToArray());
        WritePngChunk(png, "IEND"u8, []);
        return png.ToArray();
    }

    private static void WritePngChunk(Stream destination, ReadOnlySpan<byte> type, ReadOnlySpan<byte> data)
    {
        Span<byte> lenBytes = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(lenBytes, data.Length);
        destination.Write(lenBytes);
        destination.Write(type);
        destination.Write(data);

        var crc = ComputeCrc32(type, data);
        BinaryPrimitives.WriteUInt32BigEndian(lenBytes, crc);
        destination.Write(lenBytes);
    }

    private static uint ComputeCrc32(ReadOnlySpan<byte> type, ReadOnlySpan<byte> data)
    {
        var crc = 0xFFFFFFFFu;
        crc = UpdateCrc(crc, type);
        crc = UpdateCrc(crc, data);
        return crc ^ 0xFFFFFFFFu;
    }

    private static uint UpdateCrc(uint crc, ReadOnlySpan<byte> span)
    {
        foreach (var b in span)
        {
            crc ^= b;
            for (var bit = 0; bit < 8; bit++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320u : crc >> 1;
            }
        }

        return crc;
    }
#endif
}
