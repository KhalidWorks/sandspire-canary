using System;
using System.Runtime.InteropServices;
using System.Security.Principal;

public static class SchedulerBatchRight
{
    [StructLayout(LayoutKind.Sequential)]
    private struct ObjectAttributes
    {
        public int Length;
        public IntPtr RootDirectory, ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor, SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LsaString
    {
        public ushort Length, MaximumLength;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string Buffer;
    }

    [DllImport("advapi32.dll")]
    private static extern uint LsaOpenPolicy(IntPtr system, ref ObjectAttributes attributes,
        uint access, out IntPtr policy);
    [DllImport("advapi32.dll")]
    private static extern uint LsaAddAccountRights(IntPtr policy, byte[] sid,
        LsaString[] rights, uint count);
    [DllImport("advapi32.dll")]
    private static extern uint LsaRemoveAccountRights(IntPtr policy, byte[] sid,
        byte allRights, LsaString[] rights, uint count);
    [DllImport("advapi32.dll")]
    private static extern uint LsaClose(IntPtr policy);
    [DllImport("advapi32.dll")]
    private static extern uint LsaNtStatusToWinError(uint status);

    public static uint Set(string sid, bool grant)
    {
        const uint lookupNames = 0x800, createAccount = 0x10;
        const uint objectNameNotFound = 0xC0000034;
        var account = new SecurityIdentifier(sid);
        var bytes = new byte[account.BinaryLength];
        account.GetBinaryForm(bytes, 0);
        const string right = "SeBatchLogonRight";
        var rights = new[] { new LsaString {
            Buffer = right, Length = (ushort)(right.Length * 2),
            MaximumLength = (ushort)((right.Length + 1) * 2)
        } };
        var attributes = new ObjectAttributes { Length = Marshal.SizeOf(typeof(ObjectAttributes)) };
        IntPtr policy;
        uint status = LsaOpenPolicy(IntPtr.Zero, ref attributes,
            lookupNames | (grant ? createAccount : 0), out policy);
        if (status != 0) return LsaNtStatusToWinError(status);
        try
        {
            status = grant ? LsaAddAccountRights(policy, bytes, rights, 1)
                : LsaRemoveAccountRights(policy, bytes, 0, rights, 1);
            if (!grant && status == objectNameNotFound) return 0;
            return LsaNtStatusToWinError(status);
        }
        finally { LsaClose(policy); }
    }
}
