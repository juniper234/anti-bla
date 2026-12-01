using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace AntiBla.FixtureQualification
{
    // Runs outside the guardian Job; the sentinel is a direct child of this controller.
    internal sealed class Controller
    {
        private long deadlineMs;
        private readonly Stopwatch clock = Stopwatch.StartNew();
        private readonly string runId;
        private readonly string scenario;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientPid);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(IntPtr process, uint code);

        private Controller(string scenario, string runId)
        {
            this.scenario = scenario;
            this.runId = runId;
            deadlineMs = scenario == "blocked-input" ? 45000 : 15000;
        }

        private int Remaining()
        {
            long remaining = deadlineMs - clock.ElapsedMilliseconds;
            if (remaining <= 0) throw new TimeoutException("Case deadline");
            return (int)remaining;
        }

        private void Event(string name, string fields)
        {
            Console.WriteLine("{\"run\":\"" + runId + "\",\"case\":\"" + scenario
                + "\",\"event\":\"" + name + "\",\"elapsedMs\":" + clock.ElapsedMilliseconds.ToString(Program.Invariant)
                + fields + "}");
        }

        private static void Require(bool value, string message)
        {
            if (!value) throw new InvalidDataException(message);
        }

        private void ReadExact(Stream source, byte[] buffer)
        {
            int offset = 0;
            while (offset < buffer.Length)
            {
                Task<int> read = source.ReadAsync(buffer, offset, buffer.Length - offset);
                if (!read.Wait(Remaining())) throw new TimeoutException("Fixture read");
                int count = read.GetAwaiter().GetResult();
                if (count == 0) throw new EndOfStreamException("Incomplete fixture record");
                offset += count;
            }
        }

        private string GuardianLine(Process guardian)
        {
            var result = new StringBuilder();
            var next = new byte[1];
            while (result.Length < 80)
            {
                ReadExact(guardian.StandardOutput.BaseStream, next);
                if (next[0] == 10)
                {
                    if (result.Length > 0 && result[result.Length - 1] == '\r') result.Length--;
                    return result.ToString();
                }
                Require(next[0] == 13 || (next[0] >= 32 && next[0] <= 126), "Invalid guardian protocol");
                result.Append((char)next[0]);
            }
            throw new InvalidDataException("Oversized guardian record");
        }

        private static string IdentityFields(int pid, ulong creation)
        {
            return ",\"pid\":" + pid.ToString(Program.Invariant)
                + ",\"creationFileTime\":\"" + creation.ToString(Program.Invariant) + "\"";
        }

        private ObservedProcess Capture(string role, int pid, ulong creation)
        {
            var observed = ObservedProcess.Capture(pid, creation);
            try
            {
                Event(role + "-alive", IdentityFields(pid, creation));
                return observed;
            }
            catch { observed.Dispose(); throw; }
        }

        private void ConnectPeer(NamedPipeServerStream pipe, int pid, ObservedProcess witness)
        {
            Task connect = Task.Factory.FromAsync(pipe.BeginWaitForConnection, pipe.EndWaitForConnection, null);
            if (!connect.Wait(Remaining())) throw new TimeoutException("Fixture connection");
            uint clientPid;
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out clientPid)) throw new Win32Exception();
            Require(clientPid == (uint)pid && !witness.Exited(), "Reporter is not the witnessed process");
        }

        private void Ready(NamedPipeServerStream pipe, int pid, ObservedProcess witness)
        {
            ConnectPeer(pipe, pid, witness);
            var marker = new byte[1];
            ReadExact(pipe, marker);
            Require(marker[0] == 'R', "Missing fixture readiness marker");
        }

        // Only accepts Process objects returned by our own fixed-image StartFixture.
        private static bool StopDirect(Process process, uint exitCode)
        {
            if (process == null || process.HasExited) return false;
            bool issued = TerminateProcess(process.Handle, exitCode);
            if (!issued)
            {
                int error = Marshal.GetLastWin32Error();
                if (!process.HasExited) throw new Win32Exception(error);
            }
            if (!process.WaitForExit(3000)) throw new TimeoutException("Direct fixture cleanup");
            return issued;
        }

        private string ExchangeCleanupRequest(Process guardian, string command)
        {
            byte[] request = Encoding.ASCII.GetBytes(command + "\n");
            var input = guardian.StandardInput.BaseStream;
            if (!input.WriteAsync(request, 0, request.Length).Wait(Remaining())) throw new TimeoutException("Guardian input");
            if (!input.FlushAsync().Wait(Remaining())) throw new TimeoutException("Guardian flush");
            return GuardianLine(guardian);
        }

        private string RequestCleanup(Process guardian, bool cancel)
        {
            Event(cancel ? "requesting-cancel" : "requesting-close", "");
            string reply = ExchangeCleanupRequest(guardian, cancel ? "CANCEL" : "CLOSE");
            Require(guardian.WaitForExit(Remaining()) && guardian.ExitCode == 0, "Guardian cleanup failed");
            return reply;
        }

        private string RequestCloseReceipt(Process guardian, string order)
        {
            string nonce = Guid.NewGuid().ToString("N");
            Event(order + "-close-request", ",\"requestNonce\":\"" + nonce + "\"");
            string[] reply = ExchangeCleanupRequest(guardian, "CLOSE " + nonce).Split(' ');
            Require(reply.Length == 3 && reply[0] == "CLOSED" && reply[1] == nonce && Program.IsCanonicalId(reply[2]),
                "Missing close receipt for this request");
            Event(order + "-close-receipt", ",\"requestNonce\":\"" + reply[1] + "\",\"receiptId\":\"" + reply[2] + "\"");
            return reply[2];
        }

        private uint RecordJobCounts(string reply, string header, string eventName, out uint active)
        {
            string[] counts = reply.Split(' ');
            Require(counts.Length == 3 && counts[0] == header, "Unexpected Job accounting reply");
            uint total;
            if (!uint.TryParse(counts[1], NumberStyles.None, Program.Invariant, out total) ||
                !uint.TryParse(counts[2], NumberStyles.None, Program.Invariant, out active))
                throw new InvalidDataException("Invalid Job accounting counts");
            Event(eventName, ",\"totalProcesses\":" + total.ToString(Program.Invariant) +
                ",\"activeProcesses\":" + active.ToString(Program.Invariant));
            return total;
        }

        private int[] RecordJobMembers(Process guardian, uint active, string eventName)
        {
            string[] record = GuardianLine(guardian).Split(' ');
            Require(record.Length == 2 && record[0] == "MEMBERS", "Missing Job member list");
            string[] fields = record[1].Split(',');
            Require(fields.Length == active && fields.Length <= Program.MaxJobMembers, "Incomplete Job member list");
            var pids = new int[fields.Length];
            for (int i = 0; i < fields.Length; i++)
            {
                int pid;
                Require(Int32.TryParse(fields[i], NumberStyles.None, Program.Invariant, out pid) &&
                    pid > 0 && pid.ToString(Program.Invariant) == fields[i] && (i == 0 || pid > pids[i - 1]),
                    "Invalid or repeated Job member");
                pids[i] = pid;
            }
            Event(eventName, ",\"memberPids\":\"" + record[1] + "\"");
            return pids;
        }

        private void ObserveRepeatedClose(Process guardian, ObservedProcess root, ObservedProcess leaf, ObservedProcess sentinel)
        {
            string first = RequestCloseReceipt(guardian, "first");
            Require(root.WaitForExit(Remaining()) && leaf.WaitForExit(Remaining()) && !sentinel.Exited() && !guardian.HasExited,
                "Missing independent cleanup observation before repeat close");
            Event("tree-exited-before-repeat", "");
            Require(RequestCloseReceipt(guardian, "second") == first, "Repeated close changed the release receipt");
            Require(guardian.WaitForExit(Remaining()) && guardian.ExitCode == 0, "Guardian did not finish the repeat close");
        }

        private void ObserveBlockedInput(Process guardian, ObservedProcess root, ObservedProcess leaf, ObservedProcess sentinel)
        {
            var input = guardian.StandardInput.BaseStream;
            input.WriteByte((byte)'C');
            if (!input.FlushAsync().Wait(Remaining())) throw new TimeoutException("Partial close flush");
            Require(GuardianLine(guardian) == "READ C", "Guardian did not consume the close prefix");
            Require(!root.Exited() && !leaf.Exited() && !sentinel.Exited() && !guardian.HasExited,
                "A fixture exited before the blocked-input observation");
            Event("partial-close-read", "");
            // Keep stdin open without sending the remaining bytes or closing the Job.
            long sampleAt = clock.ElapsedMilliseconds + 1000;
            long waitMs;
            while ((waitMs = sampleAt - clock.ElapsedMilliseconds) > 0)
            {
                Require(!guardian.WaitForExit(Math.Min((int)waitMs, Remaining())),
                    "Guardian exited during the partial-input observation interval");
            }
            Require(!root.Exited() && !leaf.Exited() && !sentinel.Exited() && !guardian.HasExited,
                "Missing live participants while input was still incomplete");
            Event("tree-alive-with-partial-input", "");
            Require(guardian.WaitForExit(Remaining()) && guardian.ExitCode == 124, "Missing guardian watchdog exit");
            long observedAt = clock.ElapsedMilliseconds;
            deadlineMs = Math.Min(deadlineMs, observedAt + 5000);
            Event("guardian-watchdog-exited", ",\"exitCode\":" + guardian.ExitCode.ToString(Program.Invariant));
        }

        private void CheckStaleLeafIdentity(int pid, ulong creation, ObservedProcess root, ObservedProcess leaf, ObservedProcess sentinel)
        {
            Require(creation > 1, "Cannot form a nonzero stale creation time");
            ulong stale = creation - 1;
            try
            {
                ObservedProcess.Capture(pid, stale).Dispose();
            }
            catch (ProcessCreationMismatchException error)
            {
                Require(error.ObservedCreationFileTime == creation, "Mismatch belongs to a different leaf");
                Event("stale-leaf-identity-rejected", ",\"pid\":" + pid.ToString(Program.Invariant)
                    + ",\"claimedCreationFileTime\":\"" + stale.ToString(Program.Invariant)
                    + "\",\"observedCreationFileTime\":\"" + error.ObservedCreationFileTime.ToString(Program.Invariant) + "\"");
                Require(!root.Exited() && !leaf.Exited() && !sentinel.Exited(), "A process exited during the identity check");
                Event("tree-alive-after-rejection", "");
                return;
            }
            throw new InvalidDataException("Observer accepted a stale leaf identity");
        }

        private void ObserveGuardianDeath(Process guardian, ObservedProcess root, ObservedProcess leaf, ObservedProcess sentinel)
        {
            const uint injectedCode = 47;
            using (var witness = Capture("guardian", guardian.Id, Program.Creation(guardian)))
            {
                Require(!root.Exited() && !leaf.Exited() && !sentinel.Exited() && !witness.Exited(),
                    "Missing live participants before guardian termination");
                Event("terminating-guardian", "");
                bool terminationIssued = StopDirect(guardian, injectedCode);
                Require(witness.WaitForExit(Remaining()), "Guardian exit unobserved");
                uint observedCode = witness.ExitCode();
                uint controllerCode = unchecked((uint)guardian.ExitCode);
                Event("guardian-exited", IdentityFields(guardian.Id, Program.Creation(guardian))
                    + ",\"terminationIssued\":" + (terminationIssued ? "1" : "0")
                    + ",\"exitCode\":" + observedCode.ToString(Program.Invariant)
                    + ",\"controllerExitCode\":" + controllerCode.ToString(Program.Invariant));
                Require(terminationIssued && observedCode == injectedCode && controllerCode == injectedCode,
                    "Guardian termination cause ambiguous");
            }
        }

        private bool Exercise(Process guardian, Process sentinel, NamedPipeServerStream pipe,
            NamedPipeServerStream leafReady, NamedPipeServerStream sentinelReady)
        {
            string[] rootRecord = GuardianLine(guardian).Split(' ');
            int rootPid;
            ulong rootTime;
            Require(rootRecord.Length == 3 && rootRecord[0] == "ROOT", "Expected guardian ROOT record");
            if (!int.TryParse(rootRecord[1], NumberStyles.None, Program.Invariant, out rootPid)
                || !ulong.TryParse(rootRecord[2], NumberStyles.None, Program.Invariant, out rootTime))
                throw new InvalidDataException("Malformed root identity");

            using (var root = Capture("root", rootPid, rootTime))
            using (var sentinelWitness = Capture("sentinel", sentinel.Id, Program.Creation(sentinel)))
            {
                ConnectPeer(pipe, rootPid, root);
                var barrier = new byte[1];
                ReadExact(pipe, barrier);
                Require(barrier[0] == 'B', "Missing root startup barrier");
                if (scenario == "cancel-before-leaf")
                {
                    Ready(sentinelReady, sentinel.Id, sentinelWitness);
                    Require(rootPid != sentinel.Id && !root.Exited() && !sentinelWitness.Exited() && !guardian.HasExited,
                        "Missing live fixture participants at startup");
                    Event("root-awaiting-leaf-permission", "");
                    uint active;
                    uint before = RecordJobCounts(ExchangeCleanupRequest(guardian, "PIDS"), "STATUS",
                        "startup-job-accounted", out active);
                    int[] members = RecordJobMembers(guardian, active, "startup-job-members");
                    Require(before == 1 && members.Length == 1 && members[0] == rootPid && !root.Exited() && !sentinelWitness.Exited(),
                        "Startup Job does not contain only the witnessed root");
                    uint total = RecordJobCounts(RequestCleanup(guardian, true), "CANCELLED", "cancelled-job-accounted", out active);
                    Require(total == 1 && active == 0, "Startup cancellation admitted other work or left the Job occupied");
                    Require(root.WaitForExit(Remaining()) && !sentinelWitness.Exited(), "Startup cleanup observation failed");
                    Event("root-exited-sentinel-alive", "");
                    return true;
                }
                pipe.WriteByte((byte)'S');
                pipe.Flush();
                var identity = new byte[12];
                ReadExact(pipe, identity);
                int leafPid = BitConverter.ToInt32(identity, 0);
                Require(leafPid != rootPid && leafPid != sentinel.Id && rootPid != sentinel.Id, "Fixture identities overlap");
                ulong leafCreation = BitConverter.ToUInt64(identity, 4);
                using (var leaf = Capture("leaf", leafPid, leafCreation))
                {
                    Ready(leafReady, leafPid, leaf);
                    Ready(sentinelReady, sentinel.Id, sentinelWitness);
                    Require(!root.Exited() && !leaf.Exited() && !sentinelWitness.Exited() && !guardian.HasExited,
                        "A fixture exited before the case");
                    Event("fixture-tree-ready", "");
                    if (scenario == "stale-leaf-identity")
                        CheckStaleLeafIdentity(leafPid, leafCreation, root, leaf, sentinelWitness);
                    if (scenario == "observer-loss")
                    {
                        leaf.Dispose();
                        Event("leaf-witness-disposed", "");
                    }
                    if (scenario == "parent-exit")
                    {
                        pipe.WriteByte((byte)'E');
                        var ack = new byte[1];
                        ReadExact(pipe, ack);
                        Require(ack[0] == 'A', "Missing parent exit acknowledgement");
                        Event("root-exit-acknowledged", "");
                        Require(root.WaitForExit(Remaining()) && !leaf.Exited(), "Leaf must outlive parent");
                        uint exitCode = root.ExitCode();
                        Event("root-exited-leaf-alive", ",\"exitCode\":" + exitCode.ToString(Program.Invariant));
                        Require(exitCode == Program.CooperativeRootExitCode, "Unexpected parent exit code");
                    }
                    if (scenario == "cancel-after-ready")
                    {
                        uint active;
                        uint before = RecordJobCounts(ExchangeCleanupRequest(guardian, "PIDS"), "STATUS",
                            "ready-job-accounted", out active);
                        int[] members = RecordJobMembers(guardian, active, "ready-job-members");
                        Require(Array.IndexOf(members, rootPid) >= 0 && Array.IndexOf(members, leafPid) >= 0 &&
                            Array.IndexOf(members, sentinel.Id) < 0, "Ready Job membership disagrees with fixture witnesses");
                        Require(active >= 2 && before >= active && !root.Exited() && !leaf.Exited() && !sentinelWitness.Exited(),
                            "Missing ready processes before cancellation");
                        uint after = RecordJobCounts(RequestCleanup(guardian, true), "CANCELLED", "cancelled-job-accounted", out active);
                        Require(after == before && active == 0, "Job gained a member or remained occupied during cancellation");
                    }
                    else if (scenario == "repeat-close")
                    {
                        ObserveRepeatedClose(guardian, root, leaf, sentinelWitness);
                    }
                    else if (scenario == "blocked-input")
                    {
                        ObserveBlockedInput(guardian, root, leaf, sentinelWitness);
                    }
                    else if (scenario == "guardian-death")
                    {
                        ObserveGuardianDeath(guardian, root, leaf, sentinelWitness);
                    }
                    else
                    {
                        Require(RequestCleanup(guardian, false) == "CLOSED", "Missing explicit guardian close");
                    }
                    Require(root.WaitForExit(Remaining()), "Root alive after case");
                    try { Require(leaf.WaitForExit(Remaining()), "Leaf alive after case"); }
                    catch (ObjectDisposedException)
                    {
                        if (scenario != "observer-loss") throw;
                        Require(!sentinelWitness.Exited(), "Unrelated sentinel exited");
                        Event("root-exited-leaf-unobservable-sentinel-alive", "");
                        return false;
                    }
                    Require(!sentinelWitness.Exited(), "Unrelated sentinel exited");
                    Remaining();
                    Event("tree-exited-sentinel-alive", "");
                    return true;
                }
            }
        }

        private bool RunOnce()
        {
            using (var pipe = new NamedPipeServerStream(Program.PipeName(runId), PipeDirection.InOut, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 256, 256))
            using (var leafReady = new NamedPipeServerStream(Program.PipeName(runId) + ".leaf", PipeDirection.In, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous))
            using (var sentinelReady = new NamedPipeServerStream(Program.PipeName(runId) + ".sentinel", PipeDirection.In, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous))
            using (var sentinel = Program.StartFixture("sentinel", runId))
            {
                const uint sentinelTeardownCode = 49;
                bool treeExitObserved, terminationIssued;
                try
                {
                    string guardianRole = scenario == "blocked-input" ? "guardian-input-probe" : "guardian";
                    using (var guardian = Program.StartFixture(guardianRole, runId))
                    {
                        try { treeExitObserved = Exercise(guardian, sentinel, pipe, leafReady, sentinelReady); }
                        finally { StopDirect(guardian, 48); }
                    }
                }
                finally { terminationIssued = StopDirect(sentinel, sentinelTeardownCode); }
                uint exitCode = unchecked((uint)sentinel.ExitCode);
                Event("sentinel-teardown", IdentityFields(sentinel.Id, Program.Creation(sentinel))
                    + ",\"terminationIssued\":" + (terminationIssued ? "1" : "0")
                    + ",\"exitCode\":" + exitCode.ToString(Program.Invariant));
                Require(terminationIssued && exitCode == sentinelTeardownCode, "Sentinel teardown was not confirmed");
                return treeExitObserved;
            }
        }

        internal static int Run(string scenario, string runId)
        {
            if (scenario != "close" && scenario != "parent-exit" && scenario != "guardian-death" &&
                scenario != "observer-loss" && scenario != "cancel-before-leaf" && scenario != "blocked-input" &&
                scenario != "repeat-close" && scenario != "cancel-after-ready" && scenario != "stale-leaf-identity") return 2;
            var controller = new Controller(scenario, runId);
            // Keep the backstop active during failure reporting as well as cleanup.
            using (new Timer(delegate { Environment.Exit(3); }, null, controller.deadlineMs + 10000L, Timeout.Infinite))
            {
                try
                {
                    bool treeExitObserved = controller.RunOnce();
                    controller.Remaining();
                    if (!treeExitObserved)
                    {
                        controller.Event("fixture-case-unknown", "");
                        return 4;
                    }
                    controller.Event("fixture-case-observed", "");
                    return 0;
                }
                catch (Exception e)
                {
                    controller.Event("fixture-case-unknown", "");
                    Console.Error.WriteLine(e.Message);
                    return 2;
                }
            }
        }
    }
}
