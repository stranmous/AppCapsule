using System.Text;
using System.Text.RegularExpressions;

namespace AppCapsule.Core.Sandbox;

/// <summary>
/// Renders Windows PowerShell 5.1 compatible <c>verify.ps1</c> verification scripts for
/// Windows Sandbox runs (no PS7-only <c>&amp;&amp;</c> or <c>??</c> operators), enforcing
/// strict single-quoted literal escaping and injection rejection (Spec §8.8).
/// </summary>
public sealed partial class SandboxVerifyScriptRenderer
{
    public const string DefaultCapsuleFileName = "verification.capsule";

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    [GeneratedRegex(@"^[A-Za-z0-9._-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeVolumeKeyRegex();

    [GeneratedRegex(@"^[A-Za-z0-9._-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeFileNameRegex();

    /// <summary>
    /// Safely escapes a value as a PowerShell 5.1 single-quoted literal (<c>'...'</c> with <c>'</c> doubled),
    /// rejecting any control or line-breaking characters to prevent script injection.
    /// </summary>
    public static string QuotePowerShellSingleLiteral(string value, string paramName = "value")
    {
        ArgumentNullException.ThrowIfNull(value, paramName);

        foreach (var ch in value)
        {
            if (char.IsControl(ch) || ch is '\u0085' or '\u2028' or '\u2029')
            {
                throw new ArgumentException(
                    $"PowerShell argument '{paramName}' contains disallowed control or newline character (U+{((int)ch):X4}).",
                    paramName);
            }
        }

        return "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";
    }

    /// <summary>
    /// Renders a Windows PowerShell 5.1 <c>verify.ps1</c> script tailored to <paramref name="options"/>.
    /// </summary>
    public string Render(
        SandboxRunOptions options,
        string capsuleFileName = DefaultCapsuleFileName,
        string? stagedKeyFileName = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        ValidateSafeFileName(capsuleFileName, nameof(capsuleFileName));

        string? effectiveKeyFileName = stagedKeyFileName;
        if (string.IsNullOrWhiteSpace(effectiveKeyFileName) && !string.IsNullOrWhiteSpace(options.KeyFilePath))
        {
            effectiveKeyFileName = Path.GetFileName(options.KeyFilePath.Replace('\\', '/'));
        }

        if (!string.IsNullOrWhiteSpace(effectiveKeyFileName))
        {
            ValidateSafeFileName(effectiveKeyFileName, nameof(stagedKeyFileName));
        }

        var validatedMappings = new List<(string Key, string Value)>();
        foreach (var (key, value) in options.VolumeMappings.OrderBy(static kv => kv.Key, StringComparer.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(key) || !SafeVolumeKeyRegex().IsMatch(key))
            {
                throw new ArgumentException(
                    $"Volume mapping key '{key}' contains invalid characters (allowed: letters, digits, '.', '_', '-').",
                    nameof(options));
            }

            if (string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException(
                    $"Volume mapping value for '{key}' must not be empty.",
                    nameof(options));
            }

            // Validate value characters upfront via QuotePowerShellSingleLiteral.
            _ = QuotePowerShellSingleLiteral(value, $"VolumeMappings[{key}]");
            validatedMappings.Add((key, value));
        }

        var sb = new StringBuilder(4096);
        sb.Append("# AppCapsule Windows Sandbox Verification Harness (PowerShell 5.1 compatible)\n");
        sb.Append("Set-StrictMode -Version Latest\n");
        sb.Append("$ErrorActionPreference = 'Stop'\n\n");

        sb.Append("$roInput = ").Append(QuotePowerShellSingleLiteral(SandboxWorkspaceLayout.SandboxRoInputPath)).Append('\n');
        sb.Append("$rwOutput = ").Append(QuotePowerShellSingleLiteral(SandboxWorkspaceLayout.SandboxRwOutputPath)).Append('\n');
        sb.Append("$capsuleExe = Join-Path $roInput 'capsule.exe'\n");
        sb.Append("$capsulePath = Join-Path $roInput ").Append(QuotePowerShellSingleLiteral(capsuleFileName, nameof(capsuleFileName))).Append('\n');
        sb.Append("$reportPath = Join-Path $rwOutput ").Append(QuotePowerShellSingleLiteral(SandboxWorkspaceLayout.ReportJsonFileName)).Append('\n');
        sb.Append("$logPath = Join-Path $rwOutput ").Append(QuotePowerShellSingleLiteral(SandboxWorkspaceLayout.LogFileName)).Append('\n');
        sb.Append("$sandboxVault = Join-Path $env:LOCALAPPDATA 'AppCapsuleSandboxVault'\n");
        sb.Append("$installWinget = ").Append(options.InstallWinget ? "$true" : "$false").Append('\n');
        sb.Append("$includeWingetConfig = ").Append(options.IncludeWingetConfig ? "$true" : "$false").Append('\n');

        if (!string.IsNullOrWhiteSpace(effectiveKeyFileName))
        {
            sb.Append("$keyFilePath = Join-Path $roInput ")
                .Append(QuotePowerShellSingleLiteral(effectiveKeyFileName, nameof(stagedKeyFileName)))
                .Append('\n');
        }
        else
        {
            sb.Append("$keyFilePath = $null\n");
        }

        sb.Append("\n$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()\n");
        sb.Append("$logLines = New-Object System.Collections.Generic.List[string]\n");
        sb.Append("$adaptersVerified = New-Object System.Collections.Generic.List[string]\n");
        sb.Append("$adaptersSkippedMsix = New-Object System.Collections.Generic.List[string]\n");
        sb.Append("$failures = New-Object System.Collections.Generic.List[object]\n");
        sb.Append("$undoVerified = $false\n");
        sb.Append("$exitCode = 0\n\n");

        sb.Append("""
            function Write-VerifyLog {
                param([string]$Message)
                $stamp = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
                $line = "[$stamp] $Message"
                $script:logLines.Add($line)
            }

            function Add-VerifyFailure {
                param([string]$AdapterId, [string]$Target, [string]$Reason)
                $script:failures.Add([ordered]@{
                    adapterId = $AdapterId
                    target    = $Target
                    reason    = $Reason
                })
                Write-VerifyLog "FAILURE [$AdapterId] ($Target): $Reason"
            }

            function Invoke-NativeCommand {
                param(
                    [string]$Exe,
                    [string[]]$CommandArgs
                )
                $prevEap = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try {
                    & $Exe @CommandArgs 2>&1
                } finally {
                    $ErrorActionPreference = $prevEap
                }
            }

            function Test-JsoncFile {
                param([string]$FilePath)
                $raw = [System.IO.File]::ReadAllText($FilePath, [System.Text.Encoding]::UTF8)
                $stripped = [System.Text.RegularExpressions.Regex]::Replace($raw, '/\*[\s\S]*?\*/', '')
                $stripped = [System.Text.RegularExpressions.Regex]::Replace($stripped, '(?m)^\s*//.*$', '')
                $stripped = [System.Text.RegularExpressions.Regex]::Replace($stripped, ',\s*([}\]])', '$1')
                $null = $stripped | ConvertFrom-Json
            }

            function Test-XmlFile {
                param([string]$FilePath)
                $raw = [System.IO.File]::ReadAllText($FilePath, [System.Text.Encoding]::UTF8)
                $doc = New-Object System.Xml.XmlDocument
                $doc.LoadXml($raw)
            }

            function Test-IniFile {
                param([string]$FilePath)
                $lines = [System.IO.File]::ReadAllLines($FilePath, [System.Text.Encoding]::UTF8)
                foreach ($line in $lines) {
                    $trimmed = $line.Trim()
                    if ($trimmed.Length -eq 0) { continue }
                    if ($trimmed.StartsWith(';') -or $trimmed.StartsWith('#')) { continue }
                    if ($trimmed.StartsWith('[')) {
                        if (-not $trimmed.EndsWith(']')) {
                            throw "Malformed INI section header: $trimmed"
                        }
                        continue
                    }
                    if ($trimmed.IndexOf('=') -lt 0) {
                        throw "Malformed INI line (missing '='): $trimmed"
                    }
                }
            }

            function Test-RestoredTextHygiene {
                param([string]$AdapterId, [string]$FilePath)
                $content = [System.IO.File]::ReadAllText($FilePath, [System.Text.Encoding]::UTF8)
                if ($content -match '\{\{[A-Z0-9_:-]+\}\}') {
                    Add-VerifyFailure -AdapterId $AdapterId -Target $FilePath -Reason 'Unresolved AppCapsule path token found after restore.'
                }
                if ($content -match '-----BEGIN [A-Z0-9 \-]*PRIVATE KEY(?: BLOCK)?-----') {
                    Add-VerifyFailure -AdapterId $AdapterId -Target $FilePath -Reason 'Unexpected raw PEM private key detected after restore.'
                }
                if ($content -match 'AQAAANCMnd8BFdERjHoAwE/Cl\+') {
                    Add-VerifyFailure -AdapterId $AdapterId -Target $FilePath -Reason 'Unexpected raw DPAPI Base64 ciphertext detected after restore.'
                }
            }

            try {
                if (-not (Test-Path -LiteralPath $rwOutput)) {
                    $null = New-Item -ItemType Directory -Path $rwOutput -Force
                }

                Write-VerifyLog "Starting AppCapsule Windows Sandbox verification (InstallWinget=$installWinget)."

                if (-not (Test-Path -LiteralPath $capsuleExe)) {
                    throw "Portable capsule.exe was not found at $capsuleExe"
                }
                if (-not (Test-Path -LiteralPath $capsulePath)) {
                    throw "Verification capsule was not found at $capsulePath"
                }

                if ($installWinget -and $includeWingetConfig) {
                    $wingetConfig = Join-Path (Join-Path $roInput 'winget') 'config.winget'
                    if (Test-Path -LiteralPath $wingetConfig) {
                        Write-VerifyLog "Running winget configure from $wingetConfig"
                        $wingetOutput = Invoke-NativeCommand -Exe 'winget.exe' -CommandArgs @('configure', '--file', $wingetConfig, '--accept-configuration-agreements', '--disable-interactivity')
                        foreach ($line in $wingetOutput) { Write-VerifyLog "winget: $line" }
                        if ($LASTEXITCODE -ne 0) {
                            Add-VerifyFailure -AdapterId 'winget' -Target $wingetConfig -Reason "winget configure exited with code $LASTEXITCODE."
                        }
                    } else {
                        Write-VerifyLog "Skipping winget configure: $wingetConfig not present."
                    }
                }

                $beforeRestoreUtc = [DateTime]::UtcNow.AddSeconds(-2)

                $restoreArgs = New-Object System.Collections.Generic.List[string]
                $restoreArgs.Add('restore')
                $restoreArgs.Add($capsulePath)
                $restoreArgs.Add('--vault')
                $restoreArgs.Add($sandboxVault)
                $restoreArgs.Add('--yes')
                if (-not $installWinget) {
                    $restoreArgs.Add('--preseed-missing')
                }
                if ($null -ne $keyFilePath) {
                    $restoreArgs.Add('--keyfile')
                    $restoreArgs.Add($keyFilePath)
                }

            """);

        foreach (var (key, value) in validatedMappings)
        {
            var mappingArg = $"{key}={value}";
            sb.Append("    $restoreArgs.Add('--map-volume')\n");
            sb.Append("    $restoreArgs.Add(")
                .Append(QuotePowerShellSingleLiteral(mappingArg, $"VolumeMappings[{key}]"))
                .Append(")\n");
        }

        sb.Append("""

                Write-VerifyLog ("Running capsule restore with args: " + ($restoreArgs -join ' '))
                $restoreOutput = Invoke-NativeCommand -Exe $capsuleExe -CommandArgs $restoreArgs.ToArray()
                foreach ($line in $restoreOutput) { Write-VerifyLog "restore: $line" }
                if ($LASTEXITCODE -ne 0) {
                    $exitCode = $LASTEXITCODE
                    Add-VerifyFailure -AdapterId 'capsule-restore' -Target $capsulePath -Reason "capsule.exe restore exited with code $LASTEXITCODE."
                } else {
                    foreach ($line in $restoreOutput) {
                        $text = [string]$line
                        if ($text -match 'skipped_msix_uninstalled[:\s]+([a-z0-9-]+)') {
                            if (-not $adaptersSkippedMsix.Contains($Matches[1])) {
                                $adaptersSkippedMsix.Add($Matches[1])
                            }
                        }
                    }
                }

                $manifestPath = Join-Path $roInput 'capsule.manifest.json'
                if (Test-Path -LiteralPath $manifestPath) {
                    $manifest = [System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                    foreach ($adapter in $manifest.adapters) {
                        $adapterId = [string]$adapter.adapterId
                        if ($adaptersSkippedMsix.Contains($adapterId)) {
                            continue
                        }
                        if (-not $adaptersVerified.Contains($adapterId)) {
                            $adaptersVerified.Add($adapterId)
                        }
                    }
                }

                $scanRoots = @($env:APPDATA, $env:LOCALAPPDATA)
                foreach ($root in $scanRoots) {
                    if ([string]::IsNullOrWhiteSpace($root) -or (-not (Test-Path -LiteralPath $root))) { continue }
                    $restoredFiles = Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue
                    foreach ($file in $restoredFiles) {
                        if ($file.FullName.StartsWith($sandboxVault, [StringComparison]::OrdinalIgnoreCase)) { continue }
                        if ($file.LastWriteTimeUtc -lt $beforeRestoreUtc) { continue }
                        $ext = $file.Extension.ToLowerInvariant()
                        try {
                            if ($ext -eq '.json' -or $ext -eq '.jsonc') {
                                Test-JsoncFile -FilePath $file.FullName
                                Test-RestoredTextHygiene -AdapterId 'semantic-check' -FilePath $file.FullName
                            } elseif ($ext -eq '.xml') {
                                Test-XmlFile -FilePath $file.FullName
                                Test-RestoredTextHygiene -AdapterId 'semantic-check' -FilePath $file.FullName
                            } elseif ($ext -eq '.ini' -or $ext -eq '.cfg') {
                                Test-IniFile -FilePath $file.FullName
                                Test-RestoredTextHygiene -AdapterId 'semantic-check' -FilePath $file.FullName
                            }
                        } catch {
                            Add-VerifyFailure -AdapterId 'semantic-check' -Target $file.FullName -Reason $_.Exception.Message
                        }
                    }
                }

                Write-VerifyLog 'Running capsule undo verification.'
                $undoOutput = Invoke-NativeCommand -Exe $capsuleExe -CommandArgs @('undo', '--vault', $sandboxVault)
                foreach ($line in $undoOutput) { Write-VerifyLog "undo: $line" }
                if ($LASTEXITCODE -eq 0) {
                    $undoVerified = $true
                } else {
                    if ($exitCode -eq 0) { $exitCode = $LASTEXITCODE }
                    Add-VerifyFailure -AdapterId 'capsule-undo' -Target $sandboxVault -Reason "capsule.exe undo exited with code $LASTEXITCODE."
                }
            } catch {
                if ($exitCode -eq 0) { $exitCode = 1 }
                Add-VerifyFailure -AdapterId 'sandbox-harness' -Target $capsulePath -Reason $_.Exception.Message
            } finally {
                $stopwatch.Stop()
                $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
                $logText = ($logLines -join "`n") + "`n"
                [System.IO.File]::WriteAllText($logPath, $logText, $utf8NoBom)

                $excerptCount = [Math]::Min(25, $logLines.Count)
                $excerptLines = @()
                if ($excerptCount -gt 0) {
                    $startIdx = $logLines.Count - $excerptCount
                    for ($i = $startIdx; $i -lt $logLines.Count; $i++) {
                        $excerptLines += $logLines[$i]
                    }
                }

                $passed = ($failures.Count -eq 0) -and $undoVerified -and ($exitCode -eq 0)
                $reportObj = [ordered]@{
                    passed              = $passed
                    adaptersVerified    = $adaptersVerified.ToArray()
                    adaptersSkippedMsix = $adaptersSkippedMsix.ToArray()
                    failures            = $failures.ToArray()
                    undoVerified        = $undoVerified
                    durationMs          = [long]$stopwatch.ElapsedMilliseconds
                    exitCode            = [int]$exitCode
                    logExcerpt          = ($excerptLines -join "`n")
                }

                $reportJson = ($reportObj | ConvertTo-Json -Depth 6) + "`n"
                [System.IO.File]::WriteAllText($reportPath, $reportJson, $utf8NoBom)
            }
            """);

        return sb.ToString();
    }

    /// <summary>
    /// Writes the rendered <c>verify.ps1</c> script to <see cref="SandboxWorkspaceLayout.VerifyScriptPath"/>.
    /// </summary>
    public async Task WriteVerifyScriptAsync(
        SandboxWorkspaceLayout layout,
        SandboxRunOptions options,
        string capsuleFileName = DefaultCapsuleFileName,
        string? stagedKeyFileName = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(layout);
        ArgumentException.ThrowIfNullOrWhiteSpace(layout.VerifyScriptPath);
        ct.ThrowIfCancellationRequested();

        var script = Render(options, capsuleFileName, stagedKeyFileName);
        var dir = Path.GetDirectoryName(layout.VerifyScriptPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        await File.WriteAllTextAsync(layout.VerifyScriptPath, script, Utf8NoBom, ct).ConfigureAwait(false);
    }

    private static void ValidateSafeFileName(string fileName, string paramName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName, paramName);

        if (fileName is "." or ".." ||
            fileName.Contains("..", StringComparison.Ordinal) ||
            fileName.Contains('/', StringComparison.Ordinal) ||
            fileName.Contains('\\', StringComparison.Ordinal) ||
            !SafeFileNameRegex().IsMatch(fileName))
        {
            throw new ArgumentException(
                $"Staged sandbox file name '{fileName}' must be a safe basename without path separators or special characters.",
                paramName);
        }
    }
}
