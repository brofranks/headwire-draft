Add-Type @'
using System;
using System.Text;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class ConsoleNode {
    [StructLayout(LayoutKind.Sequential)] struct SA {
        public int length; public IntPtr descriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool inherit;
    }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct SI {
        public int cb; public string reserved, desktop, title;
        public int x, y, width, height, charsX, charsY, fill, flags;
        public short show, reserved2; public IntPtr reservedPointer, stdin, stdout, stderr;
    }
    [StructLayout(LayoutKind.Sequential)] struct PI {
        public IntPtr process, thread; public int pid, tid;
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr CreateFileW(string path, uint access, uint share, ref SA sa,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool CreateProcessW(string application, StringBuilder command,
        IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr environment,
        string directory, ref SI startup, out PI process);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool FreeConsole();
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool AttachConsole(uint pid);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GenerateConsoleCtrlEvent(uint signal, uint group);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool WaitNamedPipeW(string path, uint timeout);
    static IntPtr File(string path, uint access, uint disposition) {
        var sa = new SA { length = Marshal.SizeOf<SA>(), inherit = true };
        var handle = CreateFileW(path, access, 3, ref sa, disposition, 128, IntPtr.Zero);
        if (handle == new IntPtr(-1)) throw new Win32Exception();
        return handle;
    }
    public static int Start(string exe, string conf, string stdout, string stderr) {
        var si = new SI { cb = Marshal.SizeOf<SI>(), flags = 0x100 };
        si.stdin = File("NUL", 0x80000000, 3);
        si.stdout = File(stdout, 0x40000000, 2);
        si.stderr = File(stderr, 0x40000000, 2);
        try {
            PI pi;
            var cmd = new StringBuilder("\"" + exe + "\" run \"" + conf + "\"");
            if (!CreateProcessW(exe, cmd, IntPtr.Zero, IntPtr.Zero, true, 0x10,
                IntPtr.Zero, null, ref si, out pi)) throw new Win32Exception();
            CloseHandle(pi.thread); CloseHandle(pi.process);
            return pi.pid;
        } finally {
            CloseHandle(si.stdin); CloseHandle(si.stdout); CloseHandle(si.stderr);
        }
    }
    public static void Interrupt(int pid) {
        FreeConsole();
        if (!AttachConsole((uint)pid)) throw new Win32Exception();
        if (!SetConsoleCtrlHandler(IntPtr.Zero, true)) throw new Win32Exception();
        if (!GenerateConsoleCtrlEvent(0, 0)) throw new Win32Exception();
    }
    public static void Detach() { SetConsoleCtrlHandler(IntPtr.Zero, false); FreeConsole(); }
    public static bool PipeExists() {
        if (WaitNamedPipeW(@"\\.\pipe\ProtectedPrefix\Administrators\Headwire\headwire", 1)) return true;
        int error = Marshal.GetLastWin32Error();
        if (error == 2 || error == 3) return false;
        if (error == 121 || error == 231) return true;
        throw new Win32Exception(error);
    }
}
'@
