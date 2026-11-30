using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace AntiBla.FixtureQualification {
    internal sealed class ProcessCreationMismatchException : InvalidOperationException {
        internal readonly ulong ObservedCreationFileTime;

        internal ProcessCreationMismatchException(ulong observedCreationFileTime) : base("Process creation time mismatch") {
            ObservedCreationFileTime = observedCreationFileTime;
        }
    }

    // A read-only handle to one exact process instance, never a job or a kill capability.
    internal sealed class ObservedProcess : IDisposable {
        private const uint Synchronize = 0x00100000;
        private const uint QueryLimitedInformation = 0x00001000;
        private const uint WaitObject0 = 0;
        private const uint WaitTimeout = 0x00000102;
        private const uint WaitFailed = 0xffffffff;
        private const int MaximumWaitMs = 120000;
        private readonly object gate = new object();
        private SafeWaitHandle handle;

        [StructLayout(LayoutKind.Sequential)]
        private struct FileTime {
            internal uint Low;
            internal uint High;
            internal ulong Value { get { return ((ulong)High << 32) | Low; } }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern SafeWaitHandle OpenProcess(uint access, bool inheritHandle, int processId);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint GetProcessId(SafeWaitHandle process);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(SafeWaitHandle process, out FileTime creation,
            out FileTime exit, out FileTime kernel, out FileTime user);
        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryObservedImage(SafeWaitHandle process, uint flags, StringBuilder name, ref uint size);
        [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryCurrentImage(IntPtr process, uint flags, StringBuilder name, ref uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(SafeWaitHandle process, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(SafeWaitHandle process, out uint exitCode);

        private ObservedProcess(SafeWaitHandle process) { handle = process; }

        private static string ImageName(SafeWaitHandle process, bool current) {
            var name = new StringBuilder(32768);
            uint size = (uint)name.Capacity;
            bool ok = current ? QueryCurrentImage(GetCurrentProcess(), 0, name, ref size)
                              : QueryObservedImage(process, 0, name, ref size);
            if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryFullProcessImageNameW");
            if (size == 0 || size >= name.Capacity || name.Length != size)
                throw new InvalidOperationException("Ambiguous process image name");
            return name.ToString();
        }

        private static bool Wait(SafeWaitHandle process, uint milliseconds) {
            uint result = WaitForSingleObject(process, milliseconds);
            if (result == WaitObject0) return true;
            if (result == WaitTimeout) return false;
            if (result == WaitFailed) throw new Win32Exception(Marshal.GetLastWin32Error(), "WaitForSingleObject");
            throw new InvalidOperationException("Ambiguous process wait result");
        }

        internal static ObservedProcess Capture(int pid, ulong expectedCreationFileTime) {
            if (pid <= 0) throw new ArgumentOutOfRangeException("pid");
            if (expectedCreationFileTime == 0) throw new ArgumentOutOfRangeException("expectedCreationFileTime");
            SafeWaitHandle process = OpenProcess(Synchronize | QueryLimitedInformation, false, pid);
            if (process == null || process.IsInvalid) {
                int error = Marshal.GetLastWin32Error();
                if (process != null) process.Dispose();
                throw new Win32Exception(error, "OpenProcess");
            }
            try {
                if (GetProcessId(process) != (uint)pid) throw new InvalidOperationException("Process identity mismatch");
                if (Wait(process, 0)) throw new InvalidOperationException("Process already exited");
                FileTime creation, exit, kernel, user;
                if (!GetProcessTimes(process, out creation, out exit, out kernel, out user))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetProcessTimes");
                if (creation.Value != expectedCreationFileTime) throw new ProcessCreationMismatchException(creation.Value);
                // Both names come from Windows process handles; the path is an image
                // observation, not a cryptographic identity or an execution guarantee.
                if (!String.Equals(ImageName(process, false), ImageName(process, true), StringComparison.Ordinal))
                    throw new InvalidOperationException("Process image mismatch");
                if (Wait(process, 0)) throw new InvalidOperationException("Process exited during observation");
                return new ObservedProcess(process);
            } catch { process.Dispose(); throw; }
        }

        internal bool Exited() { return WaitForExit(0); }

        internal uint ExitCode() {
            lock (gate) {
                if (handle == null) throw new ObjectDisposedException("ObservedProcess");
                if (!Wait(handle, 0)) throw new InvalidOperationException("Observed process is still running");
                uint exitCode;
                if (!GetExitCodeProcess(handle, out exitCode))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetExitCodeProcess");
                return exitCode;
            }
        }

        internal bool WaitForExit(int timeoutMs) {
            if (timeoutMs < 0 || timeoutMs > MaximumWaitMs) throw new ArgumentOutOfRangeException("timeoutMs");
            lock (gate) {
                if (handle == null) throw new ObjectDisposedException("ObservedProcess");
                return Wait(handle, (uint)timeoutMs);
            }
        }

        public void Dispose() {
            lock (gate) {
                if (handle != null) { handle.Dispose(); handle = null; }
            }
        }
    }
}
