using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;

namespace AntiBla.FixtureQualification
{
    internal static class Program
    {
        internal static readonly string Image = Assembly.GetExecutingAssembly().Location;
        internal const int FixtureLifetimeMs = 90000;
        internal const int CooperativeRootExitCode = 23;
        // Six decimal PIDs and the MEMBERS prefix fit in the 80-byte protocol record.
        internal const int MaxJobMembers = 6;
        internal static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(IntPtr process, out ulong creation, out ulong exit,
            out ulong kernel, out ulong user);

        internal static ulong Creation(Process process)
        {
            ulong creation, exit, kernel, user;
            if (!GetProcessTimes(process.Handle, out creation, out exit, out kernel, out user))
                throw new Win32Exception();
            return creation;
        }

        internal static string PipeName(string runId)
        {
            return "AntiBla.FixedTree." + runId;
        }

        internal static Process StartFixture(string role, string runId)
        {
            bool isGuardian = role == "guardian" || role == "guardian-input-probe";
            if (!isGuardian && role != "leaf" && role != "sentinel")
                throw new ArgumentException("Unknown fixture role");
            var start = new ProcessStartInfo(Image, role + " " + runId) {
                WorkingDirectory = Path.GetDirectoryName(Image), UseShellExecute = false,
                CreateNoWindow = true, RedirectStandardInput = isGuardian,
                RedirectStandardOutput = isGuardian
            };
            return Process.Start(start);
        }

        // The reporter is the known parent of the leaf. It keeps the process handle
        // through the identity handoff, even if the controller later asks it to exit.
        private static int RunRoot(string runId)
        {
            using (var pipe = new NamedPipeClientStream(".", PipeName(runId), PipeDirection.InOut))
            {
                pipe.Connect(10000);
                // No descendant may start until this run's controller releases the root.
                pipe.WriteByte((byte)'B');
                pipe.Flush();
                if (pipe.ReadByte() != 'S') return 2;
                using (var leaf = StartFixture("leaf", runId))
                {
                    using (var writer = new BinaryWriter(pipe, System.Text.Encoding.UTF8, true))
                    {
                        writer.Write(leaf.Id);
                        writer.Write(Creation(leaf));
                        writer.Flush();
                    }
                    if (pipe.ReadByte() != 'E') return 2;
                    pipe.WriteByte((byte)'A');
                    pipe.Flush();
                    return CooperativeRootExitCode;
                }
            }
        }

        internal static bool IsCanonicalId(string value)
        {
            Guid id;
            return Guid.TryParseExact(value, "N", out id) && id.ToString("N") == value;
        }

        private static int WaitAsFixture(string role, string runId)
        {
            using (var pipe = new NamedPipeClientStream(".", PipeName(runId) + "." + role, PipeDirection.Out))
            {
                pipe.Connect(10000);
                pipe.WriteByte((byte)'R');
                pipe.Flush();
                Thread.Sleep(FixtureLifetimeMs);
            }
            return 3;
        }

        private static int Main(string[] args)
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT || !Environment.Is64BitProcess)
                return 2;
            try
            {
                if (args.Length == 3 && args[0] == "exercise" && IsCanonicalId(args[2]))
                    return Controller.Run(args[1], args[2]);
                if (args.Length != 2 || !IsCanonicalId(args[1])) return 2;
                switch (args[0])
                {
                    case "guardian": return Guardian.Run(args[1], false);
                    case "guardian-input-probe": return Guardian.Run(args[1], true);
                    case "root":
                        using (new Timer(delegate { Environment.Exit(3); }, null, FixtureLifetimeMs, Timeout.Infinite))
                            return RunRoot(args[1]);
                    case "leaf":
                    case "sentinel":
                        return WaitAsFixture(args[0], args[1]);
                    default: return 2;
                }
            }
            catch (Exception)
            {
                return 2;
            }
        }
    }
}
