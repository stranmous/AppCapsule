using System.Security.Cryptography;
using System.Text;
using AppCapsule.Core.Vault.Archive;

namespace AppCapsule.Cli.Commands;

/// <summary>
/// Resolves <see cref="ArchiveCredentials"/> per the Spec §8.3 non-interactive credential contract
/// (<c>--password-stdin</c>, <c>--keyfile &lt;path&gt;</c>, or interactive masked prompt; never <c>--password</c>).
/// </summary>
internal static class CredentialPromptHelper
{
    public static ArchiveCredentials ResolveCredentials(
        CompositionRoot root,
        bool passwordStdin,
        string? keyfilePath,
        bool keyfileSpecified,
        string interactivePrompt)
    {
        ArgumentNullException.ThrowIfNull(root);

        if (keyfileSpecified && string.IsNullOrWhiteSpace(keyfilePath))
        {
            throw new ArgumentException("Option --keyfile cannot be empty or whitespace.");
        }

        if (passwordStdin && !string.IsNullOrWhiteSpace(keyfilePath))
        {
            throw new ArgumentException("Cannot specify both --password-stdin and --keyfile.");
        }

        if (!string.IsNullOrWhiteSpace(keyfilePath))
        {
            return ArchiveCredentials.FromKeyfilePath(keyfilePath.Trim());
        }

        if (passwordStdin)
        {
            var rawLine = root.StdIn.ReadLine();
            var trimmed = rawLine?.TrimEnd('\r', '\n');
            if (string.IsNullOrEmpty(trimmed))
            {
                throw new ArgumentException("No password was provided on standard input (--password-stdin).");
            }

            return ArchiveCredentials.FromPassword(trimmed);
        }

        if (ReferenceEquals(root.StdIn, System.Console.In) && !System.Console.IsInputRedirected)
        {
            return ReadMaskedConsolePassword(interactivePrompt);
        }

        throw new ArgumentException("Encrypted capsule operations require --password-stdin or --keyfile <path> in non-interactive mode.");
    }

    private static ArchiveCredentials ReadMaskedConsolePassword(string prompt)
    {
        System.Console.Error.Write(prompt);
        var chars = new List<char>();

        try
        {
            while (true)
            {
                var keyInfo = System.Console.ReadKey(intercept: true);
                if (keyInfo.Key == ConsoleKey.Enter)
                {
                    System.Console.Error.WriteLine();
                    break;
                }

                if (keyInfo.Key == ConsoleKey.Backspace)
                {
                    if (chars.Count > 0)
                    {
                        chars.RemoveAt(chars.Count - 1);
                    }

                    continue;
                }

                if (!char.IsControl(keyInfo.KeyChar))
                {
                    chars.Add(keyInfo.KeyChar);
                }
            }

            if (chars.Count == 0)
            {
                throw new ArgumentException("Passphrase must not be empty.");
            }

            var charArray = chars.ToArray();
            try
            {
                return ArchiveCredentials.FromPassword(new string(charArray));
            }
            finally
            {
                Array.Clear(charArray, 0, charArray.Length);
            }
        }
        finally
        {
            chars.Clear();
        }
    }
}
