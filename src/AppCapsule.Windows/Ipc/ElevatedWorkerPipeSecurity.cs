using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;

namespace AppCapsule.Windows.Ipc;

/// <summary>
/// Builds strict Windows ACLs (<see cref="PipeSecurity"/>) for `--elevated-worker` named pipes
/// restricted to the target/launching user SID, <c>BUILTIN\Administrators</c>, and <c>SYSTEM</c>.
/// </summary>
public static class ElevatedWorkerPipeSecurity
{
    public static IReadOnlyList<SecurityIdentifier> ResolveAllowedSids(string? allowedUserSid)
    {
        var list = new List<SecurityIdentifier>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddSid(SecurityIdentifier? sid)
        {
            if (sid is not null && seen.Add(sid.Value))
            {
                list.Add(sid);
            }
        }

        if (!string.IsNullOrWhiteSpace(allowedUserSid))
        {
            AddSid(new SecurityIdentifier(allowedUserSid.Trim()));
        }
        else
        {
            using var current = WindowsIdentity.GetCurrent();
            AddSid(current.User);
        }

        AddSid(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        AddSid(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));

        return list;
    }

    public static PipeSecurity BuildPipeSecurity(string? allowedUserSid = null)
    {
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        foreach (var sid in ResolveAllowedSids(allowedUserSid))
        {
            security.AddAccessRule(new PipeAccessRule(sid, PipeAccessRights.FullControl, AccessControlType.Allow));
        }

        return security;
    }

    public static NamedPipeServerStream CreateServerStream(string pipeName, string? allowedUserSid = null)
    {
        var validName = ElevatedWorkerProtocol.ValidatePipeName(pipeName);
        var pipeSecurity = BuildPipeSecurity(allowedUserSid);

        return NamedPipeServerStreamAcl.Create(
            validName,
            PipeDirection.InOut,
            maxNumberOfServerInstances: 1,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous,
            inBufferSize: 65536,
            outBufferSize: 65536,
            pipeSecurity);
    }
}
