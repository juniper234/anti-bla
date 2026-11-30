// Controlled-fixture research only. This is not an admitted REA owner or sandbox.
// It assumes an independently controlled guest and a trusted executable namespace;
// a path derived from this process does not prove loaded-image identity.
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace AntiBla.FixtureQualification
{
    internal static class Guardian
    {
        private const uint KillOnJobClose = 0x2000;
        private const uint Breakaway = 0x0800;
        private const uint SilentBreakaway = 0x1000;
        private const uint InheritHandle = 0x1;
        private const uint CreateSuspended = 0x00000004;
        private const uint DetachedProcess = 0x00000008;
        private const uint ExtendedStartupInfoPresent = 0x00080000;
        private const uint WaitObject0 = 0;
        private const int JobAccounting = 1;
        private const int JobProcessIdList = 3;
        private const int JobExtendedLimits = 9;
        private const int InsufficientBuffer = 122;
        private const int DeadlineMilliseconds = 30000;
        private static readonly IntPtr JobListAttribute = new IntPtr(0x0002000D);

        [StructLayout(LayoutKind.Sequential)]
        private struct BasicLimits
        {
            public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass, SchedulingClass;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct IoCounters
        {
            public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount;
            public ulong ReadTransferCount, WriteTransferCount, OtherTransferCount;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct ExtendedLimits
        {
            public BasicLimits BasicLimitInformation;
            public IoCounters IoInfo;
            public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct Accounting
        {
            public long TotalUserTime, TotalKernelTime, ThisPeriodTotalUserTime, ThisPeriodTotalKernelTime;
            public uint TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses;
        }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct StartupInfo
        {
            public uint cb;
            public IntPtr reserved, desktop, title;
            public uint x, y, xSize, ySize, xCountChars, yCountChars, fillAttribute, flags;
            public ushort showWindow, reserved2Size;
            public IntPtr reserved2, stdInput, stdOutput, stdError;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct StartupInfoEx { public StartupInfo startup; public IntPtr attributes; }
        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessInformation { public IntPtr process, thread; public uint processId, threadId; }
        [StructLayout(LayoutKind.Sequential)]
        private struct FileTime { public uint low, high; }

        private sealed class OwnedHandle : SafeHandleZeroOrMinusOneIsInvalid
        {
            internal bool? CloseSucceeded;
            internal OwnedHandle(IntPtr handle) : base(true) { SetHandle(handle); }
            protected override bool ReleaseHandle()
            {
                bool ok = CloseHandle(handle);
                CloseSucceeded = ok;
                return ok;
            }
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CreateJobObjectW(IntPtr attributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetInformationJobObject(OwnedHandle job, int infoClass, ref ExtendedLimits info, uint size);
        [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "QueryInformationJobObject")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryLimits(OwnedHandle job, int infoClass, out ExtendedLimits info, uint size, out uint returned);
        [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "QueryInformationJobObject")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryAccounting(OwnedHandle job, int infoClass, out Accounting info, uint size, out uint returned);
        [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "QueryInformationJobObject")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryProcessIds(OwnedHandle job, int infoClass, [Out] byte[] data, uint size, out uint returned);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetHandleInformation(IntPtr handle, out uint flags);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool InitializeProcThreadAttributeList(IntPtr list, uint count, uint flags, ref UIntPtr size);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute, IntPtr value, UIntPtr size, IntPtr previous, IntPtr returned);
        [DllImport("kernel32.dll")]
        private static extern void DeleteProcThreadAttributeList(IntPtr list);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateProcessW(string applicationName, StringBuilder commandLine,
            IntPtr processAttributes, IntPtr threadAttributes, [MarshalAs(UnmanagedType.Bool)] bool inheritHandles,
            uint flags, IntPtr environment, string currentDirectory, ref StartupInfoEx startup, out ProcessInformation process);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsProcessInJob(OwnedHandle process, OwnedHandle job, [MarshalAs(UnmanagedType.Bool)] out bool result);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(OwnedHandle thread);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetProcessTimes(OwnedHandle process, out FileTime creation, out FileTime exit, out FileTime kernel, out FileTime user);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TerminateJobObject(OwnedHandle job, uint exitCode);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(OwnedHandle handle, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern uint GetModuleFileNameW(IntPtr module, StringBuilder fileName, uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr handle);

        private static void Require(bool condition, [CallerLineNumber] int line = 0)
        {
            if (!condition) throw new InvalidOperationException("precondition at line " + line.ToString(CultureInfo.InvariantCulture));
        }
        private static bool ValidRunId(string value)
        {
            if (value == null || value.Length != 32) return false;
            foreach (char c in value) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
            return true;
        }
        private static int Remaining(Stopwatch clock)
        {
            long remaining = DeadlineMilliseconds - clock.ElapsedMilliseconds;
            return remaining > 0 ? (int)remaining : 0;
        }
        private static string CurrentExecutable()
        {
            var value = new StringBuilder(32768);
            uint count = GetModuleFileNameW(IntPtr.Zero, value, (uint)value.Capacity);
            Require(count > 0 && count < value.Capacity);
            string path = value.ToString();
            Require(path.IndexOf('"') < 0);
            return path;
        }
        private static string ReadCleanupRequest(Stream input, Stream output, bool confirmPrefix, out string nonce)
        {
            nonce = null;
            var word = new StringBuilder(6);
            int next = input.ReadByte();
            if (confirmPrefix)
            {
                Require(next == 'C');
                WriteProtocolLine(output, "READ C");
            }
            while (next >= 'A' && next <= 'Z' && word.Length < 6)
            {
                word.Append((char)next);
                next = input.ReadByte();
            }
            string request = word.ToString();
            if (request == "CLOSE" && next == ' ')
            {
                var token = new char[32];
                for (int i = 0; i < token.Length; i++)
                {
                    int value = input.ReadByte();
                    Require(value >= 0 && value <= 127);
                    token[i] = (char)value;
                }
                nonce = new string(token);
                Require(ValidRunId(nonce));
                next = input.ReadByte();
            }
            if (next == '\r') next = input.ReadByte();
            Require(next == '\n' && (request == "CLOSE" || request == "CANCEL" || request == "STATUS" || request == "PIDS"));
            return request;
        }
        private static string GetJobMembers(OwnedHandle job, Accounting before)
        {
            // JOBOBJECT_BASIC_PROCESS_ID_LIST has two DWORD counts followed by ULONG_PTR PIDs.
            const int header = 8;
            var data = new byte[header + Program.MaxJobMembers * IntPtr.Size];
            uint returned;
            Require(QueryProcessIds(job, JobProcessIdList, data, (uint)data.Length, out returned));
            uint count = BitConverter.ToUInt32(data, 4);
            Require(count >= 2 && count <= Program.MaxJobMembers && count == BitConverter.ToUInt32(data, 0));
            Require(returned >= header + count * IntPtr.Size && returned <= data.Length && count == before.ActiveProcesses);
            var pids = new int[count];
            for (int i = 0; i < pids.Length; i++)
            {
                ulong value = BitConverter.ToUInt64(data, header + i * IntPtr.Size);
                Require(value > 0 && value <= Int32.MaxValue);
                pids[i] = (int)value;
            }
            Array.Sort(pids);
            for (int i = 1; i < pids.Length; i++) Require(pids[i] != pids[i - 1]);
            Accounting after;
            uint bytes = (uint)Marshal.SizeOf(typeof(Accounting));
            Require(QueryAccounting(job, JobAccounting, out after, bytes, out returned) && returned == bytes);
            Require(before.TotalProcesses == after.TotalProcesses && before.ActiveProcesses == after.ActiveProcesses);
            return String.Join(",", Array.ConvertAll(pids, pid => pid.ToString(CultureInfo.InvariantCulture)));
        }
        private static void WriteProtocolLine(Stream output, string line)
        {
            byte[] bytes = Encoding.ASCII.GetBytes(line + "\n");
            output.Write(bytes, 0, bytes.Length);
            output.Flush();
        }
        private static void CloseChecked(OwnedHandle handle)
        {
            Require(handle != null && !handle.IsInvalid);
            handle.Dispose();
            Require(handle.IsClosed && handle.CloseSucceeded == true);
        }

        internal static int Run(string runId, bool confirmPrefix)
        {
            if (!ValidRunId(runId)) return 2;
            var clock = Stopwatch.StartNew();
            var finished = new ManualResetEvent(false);
            var watchdog = new Thread(delegate()
            {
                for (;;)
                {
                    int remaining = Remaining(clock);
                    if (remaining == 0)
                    {
                        if (!finished.WaitOne(0)) Environment.Exit(124);
                        return;
                    }
                    if (finished.WaitOne(remaining)) return;
                }
            });
            watchdog.IsBackground = true;
            watchdog.Start();
            OwnedHandle job = null, process = null, thread = null;
            IntPtr list = IntPtr.Zero, values = IntPtr.Zero, rawJob = IntPtr.Zero;
            bool listInitialized = false;
            ProcessInformation pi = new ProcessInformation();
            string stage = "startup";
            try
            {
                // The diagnostic's known x64 structure sizes avoid silently
                // interpreting a different layout as a verified limit policy.
                Require(IntPtr.Size == 8 && Marshal.SizeOf(typeof(ExtendedLimits)) == 144 && Marshal.SizeOf(typeof(Accounting)) == 48);
                stage = "job-create";
                rawJob = CreateJobObjectW(IntPtr.Zero, null);
                Require(rawJob != IntPtr.Zero && rawJob != new IntPtr(-1));
                job = new OwnedHandle(rawJob); rawJob = IntPtr.Zero;
                uint handleFlags;
                Require(GetHandleInformation(job.DangerousGetHandle(), out handleFlags) && (handleFlags & InheritHandle) == 0);
                Accounting initialAccounting; uint returned;
                Require(QueryAccounting(job, JobAccounting, out initialAccounting, (uint)Marshal.SizeOf(typeof(Accounting)), out returned) && returned == (uint)Marshal.SizeOf(typeof(Accounting)));
                Require(initialAccounting.ActiveProcesses == 0 && initialAccounting.TotalProcesses == 0);
                stage = "job-policy";
                var limits = new ExtendedLimits(); limits.BasicLimitInformation.LimitFlags = KillOnJobClose;
                Require(SetInformationJobObject(job, JobExtendedLimits, ref limits, (uint)Marshal.SizeOf(typeof(ExtendedLimits))));
                ExtendedLimits observed;
                Require(QueryLimits(job, JobExtendedLimits, out observed, (uint)Marshal.SizeOf(typeof(ExtendedLimits)), out returned) && returned == (uint)Marshal.SizeOf(typeof(ExtendedLimits)));
                uint flags = observed.BasicLimitInformation.LimitFlags;
                Require((flags & KillOnJobClose) != 0 && (flags & (Breakaway | SilentBreakaway)) == 0);

                stage = "job-list-attribute";
                UIntPtr size = UIntPtr.Zero;
                bool sizing = InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
                int error = Marshal.GetLastWin32Error();
                Require(!sizing && error == InsufficientBuffer && size.ToUInt64() > 0 && size.ToUInt64() <= 4096);
                list = Marshal.AllocHGlobal(checked((int)size.ToUInt64()));
                Require(InitializeProcThreadAttributeList(list, 1, 0, ref size));
                listInitialized = true;
                values = Marshal.AllocHGlobal(IntPtr.Size);
                Marshal.WriteIntPtr(values, job.DangerousGetHandle());
                Require(UpdateProcThreadAttribute(list, 0, JobListAttribute, values, (UIntPtr)(uint)IntPtr.Size, IntPtr.Zero, IntPtr.Zero));
                var startup = new StartupInfoEx(); startup.startup.cb = (uint)Marshal.SizeOf(typeof(StartupInfoEx)); startup.attributes = list;
                string executable = CurrentExecutable();
                var command = new StringBuilder("\"" + executable + "\" root " + runId);
                stage = "create-suspended-root";
                Require(Remaining(clock) > 0);
                // The fixed root uses its private pipe for all I/O and needs no console.
                bool created = CreateProcessW(executable, command, IntPtr.Zero, IntPtr.Zero, false,
                    CreateSuspended | DetachedProcess | ExtendedStartupInfoPresent, IntPtr.Zero, null, ref startup, out pi);
                // Output handles are not authority on API failure. Never close
                // undefined values that could name an unrelated live handle.
                if (!created) pi = new ProcessInformation();
                Require(created);
                // Wrap both original handles before any fixture work can run.
                process = new OwnedHandle(pi.process); pi.process = IntPtr.Zero;
                thread = new OwnedHandle(pi.thread); pi.thread = IntPtr.Zero;
                Require(!process.IsInvalid && !thread.IsInvalid && pi.processId != 0);
                DeleteProcThreadAttributeList(list); listInitialized = false;
                Marshal.FreeHGlobal(values); values = IntPtr.Zero;
                Marshal.FreeHGlobal(list); list = IntPtr.Zero;
                stage = "verify-and-resume-root";
                bool inJob;
                Require(IsProcessInJob(process, job, out inJob) && inJob);
                FileTime creation, exit, kernel, user;
                Require(GetProcessTimes(process, out creation, out exit, out kernel, out user));
                ulong start = ((ulong)creation.high << 32) | creation.low;
                Require(start != 0 && Remaining(clock) > 0);
                Require(ResumeThread(thread) == 1);
                CloseChecked(thread); thread = null;
                stage = "publish-root";
                Stream output = Console.OpenStandardOutput();
                WriteProtocolLine(output, "ROOT " + pi.processId.ToString(CultureInfo.InvariantCulture) + " " + start.ToString(CultureInfo.InvariantCulture));
                stage = "read-cleanup-request";
                Require(Remaining(clock) > 0);
                Stream input = Console.OpenStandardInput();
                string nonce;
                string request = ReadCleanupRequest(input, output, confirmPrefix, out nonce);
                if (request == "STATUS" || request == "PIDS")
                {
                    // Snapshot this Job while the ready tree is still waiting. The
                    // controller must send CANCEL before any cleanup takes place.
                    stage = "pre-cancel-accounting";
                    Accounting beforeCancel;
                    uint bytes = (uint)Marshal.SizeOf(typeof(Accounting));
                    Require(QueryAccounting(job, JobAccounting, out beforeCancel, bytes, out returned) && returned == bytes);
                    WriteProtocolLine(output, String.Format(CultureInfo.InvariantCulture,
                        "STATUS {0} {1}", beforeCancel.TotalProcesses, beforeCancel.ActiveProcesses));
                    if (request == "PIDS")
                    {
                        stage = "pre-cancel-members";
                        WriteProtocolLine(output, "MEMBERS " + GetJobMembers(job, beforeCancel));
                    }
                    request = ReadCleanupRequest(input, output, false, out nonce);
                    Require(request == "CANCEL");
                }

                // Only an explicit CLOSE may produce CLOSED. Job membership,
                // root-handle signal, empty accounting and handle closure are
                // all observed while the original owner still holds authority.
                stage = "terminate-job";
                Require(Remaining(clock) > 0 && TerminateJobObject(job, 0));
                int wait = Remaining(clock);
                Require(wait > 0 && WaitForSingleObject(process, (uint)wait) == WaitObject0);
                Accounting accounting = new Accounting();
                do
                {
                    Require(Remaining(clock) > 0 && QueryAccounting(job, JobAccounting, out accounting, (uint)Marshal.SizeOf(typeof(Accounting)), out returned) && returned == (uint)Marshal.SizeOf(typeof(Accounting)));
                    if (accounting.ActiveProcesses == 0) break;
                    Thread.Sleep(Math.Min(10, Remaining(clock)));
                } while (Remaining(clock) > 0);
                Require(accounting.ActiveProcesses == 0 && accounting.TotalProcesses > 0 && Remaining(clock) > 0);
                stage = "close-handles";
                CloseChecked(process); process = null;
                CloseChecked(job); job = null;
                Require(Remaining(clock) > 0);
                stage = "publish-closed";
                if (nonce != null)
                {
                    // Only this protocol session survives the close. Its Job and process
                    // handles are already released, so a retry can only replay the receipt.
                    string receipt = Guid.NewGuid().ToString("N");
                    WriteProtocolLine(output, "CLOSED " + nonce + " " + receipt);
                    stage = "repeat-close";
                    string secondNonce;
                    Require(ReadCleanupRequest(input, output, false, out secondNonce) == "CLOSE");
                    Require(secondNonce != null && secondNonce != nonce && Remaining(clock) > 0);
                    WriteProtocolLine(output, "CLOSED " + secondNonce + " " + receipt);
                    return 0;
                }
                string reply = request == "CLOSE" ? "CLOSED" : String.Format(CultureInfo.InvariantCulture,
                    "CANCELLED {0} {1}", accounting.TotalProcesses, accounting.ActiveProcesses);
                WriteProtocolLine(output, reply);
                return 0;
            }
            catch (Exception error)
            {
                try { Console.Error.WriteLine("GUARDIAN_FAIL " + stage + " " + error.GetType().Name + " " + error.Message); Console.Error.Flush(); }
                catch { }
                return 1;
            }
            finally
            {
                if (listInitialized) DeleteProcThreadAttributeList(list);
                if (values != IntPtr.Zero) Marshal.FreeHGlobal(values);
                if (list != IntPtr.Zero) Marshal.FreeHGlobal(list);
                if (pi.thread != IntPtr.Zero) CloseHandle(pi.thread);
                if (pi.process != IntPtr.Zero) CloseHandle(pi.process);
                if (thread != null) thread.Dispose();
                if (process != null) process.Dispose();
                if (job != null) job.Dispose();
                if (rawJob != IntPtr.Zero && rawJob != new IntPtr(-1)) CloseHandle(rawJob);
                finished.Set();
                if (watchdog.Join(1000)) finished.Dispose();
            }
        }
    }
}
