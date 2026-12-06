using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace AppCapsule.Windows.Tests.Rescue;

/// <summary>
/// Test-only helper calling Windows <c>offreg.dll</c> to construct genuine Windows REGF binary hives
/// without requiring <c>SeBackupPrivilege</c> or mutating live <c>HKCU</c>/<c>HKLM</c> registry hives.
/// </summary>
internal static class TestOffRegHiveBuilder
{
    public const uint RegSz = 1;
    public const uint RegExpandSz = 2;
    public const uint RegBinary = 3;
    public const uint RegDword = 4;
    public const uint RegMultiSz = 7;
    public const uint RegQword = 11;

    public static void BuildHive(string outputPath, Action<OffRegHiveSession> populate)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        ArgumentNullException.ThrowIfNull(populate);

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outputPath))!);
        if (File.Exists(outputPath))
        {
            File.Delete(outputPath);
        }

        var err = NativeMethods.ORCreateHive(out var hiveHandle);
        if (err != 0)
        {
            throw new Win32Exception((int)err, $"ORCreateHive failed with Win32 error {err}.");
        }

        try
        {
            var session = new OffRegHiveSession(hiveHandle);
            populate(session);

            var saveErr = NativeMethods.ORSaveHive(hiveHandle, outputPath, 6, 1);
            if (saveErr != 0)
            {
                throw new Win32Exception((int)saveErr, $"ORSaveHive failed with Win32 error {saveErr}.");
            }
        }
        finally
        {
            _ = NativeMethods.ORCloseHive(hiveHandle);
        }
    }

    internal sealed class OffRegHiveSession(nint rootHandle)
    {
        public void SetString(string subKeyPath, string valueName, string value) =>
            SetRawValue(subKeyPath, valueName, RegSz, Encoding.Unicode.GetBytes(value + '\0'));

        public void SetExpandString(string subKeyPath, string valueName, string value) =>
            SetRawValue(subKeyPath, valueName, RegExpandSz, Encoding.Unicode.GetBytes(value + '\0'));

        public void SetDword(string subKeyPath, string valueName, uint value)
        {
            var bytes = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(bytes, value);
            SetRawValue(subKeyPath, valueName, RegDword, bytes);
        }

        public void SetQword(string subKeyPath, string valueName, ulong value)
        {
            var bytes = new byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(bytes, value);
            SetRawValue(subKeyPath, valueName, RegQword, bytes);
        }

        public void SetMultiString(string subKeyPath, string valueName, IReadOnlyList<string> values)
        {
            var joined = values.Count == 0
                ? "\0"
                : string.Join('\0', values) + "\0\0";
            SetRawValue(subKeyPath, valueName, RegMultiSz, Encoding.Unicode.GetBytes(joined));
        }

        public void SetBinary(string subKeyPath, string valueName, byte[] data) =>
            SetRawValue(subKeyPath, valueName, RegBinary, data);

        private void SetRawValue(string subKeyPath, string valueName, uint type, byte[] data)
        {
            var targetKey = OpenOrCreateKeyPath(subKeyPath, out var openedHandles);
            try
            {
                var setErr = NativeMethods.ORSetValue(targetKey, valueName, type, data, (uint)data.Length);
                if (setErr != 0)
                {
                    throw new Win32Exception((int)setErr, $"ORSetValue('{subKeyPath}'\\'{valueName}') failed with Win32 error {setErr}.");
                }
            }
            finally
            {
                for (var i = openedHandles.Count - 1; i >= 0; i--)
                {
                    _ = NativeMethods.ORCloseKey(openedHandles[i]);
                }
            }
        }

        private nint OpenOrCreateKeyPath(string subKeyPath, out List<nint> openedHandles)
        {
            openedHandles = [];
            var normalized = subKeyPath.Replace('/', '\\').Trim('\\');
            if (string.IsNullOrEmpty(normalized))
            {
                return rootHandle;
            }

            var current = rootHandle;
            foreach (var segment in normalized.Split('\\', StringSplitOptions.RemoveEmptyEntries))
            {
                var err = NativeMethods.ORCreateKey(current, segment, null, 0, nint.Zero, out var nextKey, out _);
                if (err != 0)
                {
                    throw new Win32Exception((int)err, $"ORCreateKey('{segment}') failed with Win32 error {err}.");
                }

                openedHandles.Add(nextKey);
                current = nextKey;
            }

            return current;
        }
    }

    private static class NativeMethods
    {
        [DllImport("offreg.dll", CharSet = CharSet.Unicode)]
        public static extern uint ORCreateHive(out nint hKeyResult);

        [DllImport("offreg.dll", CharSet = CharSet.Unicode)]
        public static extern uint ORCreateKey(
            nint handle,
            string lpSubKey,
            string? lpClass,
            uint dwOptions,
            nint pSecurityDescriptor,
            out nint phkResult,
            out uint pdwDisposition);

        [DllImport("offreg.dll", CharSet = CharSet.Unicode)]
        public static extern uint ORSetValue(
            nint handle,
            string lpValueName,
            uint dwType,
            byte[] lpData,
            uint cbData);

        [DllImport("offreg.dll", CharSet = CharSet.Unicode)]
        public static extern uint ORSaveHive(
            nint handle,
            string lpHivePath,
            uint dwOsMajorVersion,
            uint dwOsMinorVersion);

        [DllImport("offreg.dll")]
        public static extern uint ORCloseKey(nint handle);

        [DllImport("offreg.dll")]
        public static extern uint ORCloseHive(nint handle);
    }
}
