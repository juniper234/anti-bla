# Windows process-tree fixture

This research harness asks whether an independently observed, fixed process tree exits when its guardian closes an original Windows Job or dies. The tested executable can start only its own fixture roles. The product has no entry point into this directory.

## Local build and observer checks

From the repository root on 64-bit Windows, use an existing, owned output directory. The build creates a unique subdirectory, records compiler, source and image hashes in `build.json`, and compiles with warnings treated as errors.

```powershell
node scripts/research/rea-guardian/windows-fixture/build-fixture.mjs "$env:TEMP" --check-observer
node --test test/research/guardian-fixture-events.test.mjs
```

The observer check is a separate executable compiled from `Observer.cs` and `ObserverSelfCheck.cs`. It tests its own live process handle, identity mismatch, invalid timeouts and disposal. The event tests exercise synthetic transcripts. Neither operation starts the process tree.

## Ownership and observation

| Participant | Holds or observes | Behavior on loss |
| --- | --- | --- |
| Guardian | Sole handle to an unnamed, non-inheritable Job. Creates the fixed root suspended inside that Job and verifies membership before resume. | A normal close requests termination, waits on its root handle, checks empty Job accounting and closes its handles. Windows applies kill-on-close on the last Job handle. |
| Root | Original handle to the leaf it starts. Reports its leaf's PID and creation FILETIME through a per-run pipe. | Can be asked to exit while its leaf remains alive. |
| Independently implemented observer, in the controller | Retained query/synchronize process handles for root, leaf and sentinel, plus the guardian in the guardian-death case. Confirms PID, creation FILETIME and image path before observing liveness. Holds zero Job handles. | Loss of this observer makes the case inconclusive. |
| Controller | Original handles for its guardian and unrelated sentinel. Checks the named-pipe peer PID for each readiness report. | The outer environment controller owns teardown if this process fails. The guardian also has a 30-second local watchdog. |
| Outer runner | Chooses a fresh challenge for each case, launches the freshly compiled controller, retains bounded output and validates the case result. | A missing or malformed result is recorded as unknown. The approved guest operator retains responsibility for disposal. |

When a case starts a leaf, the leaf and sentinel reach their waiting code before cleanup starts. Their 90-second fallback lifetime exceeds every case deadline. The usual observation window is 15 seconds. The blocked-input case has a 45-second window so the guardian's existing 30-second watchdog can fire. A process path and timestamps corroborate which process instance was observed. An independently protected build directory is still necessary for image integrity. [Windows Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) · [Pipe peer identity](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeclientprocessid)

## Live exercise in an independently verified disposable guest

Use an isolated Windows x64 environment with a trusted executable namespace and independently controlled teardown. Verify the guest, filesystem, credentials and network boundaries outside the fixture. The command-line flag records operator intent only. Keep a host-side record of the image, source revision, test output and guest disposition. A lost guest or missing final evidence makes the affected case unknown.

```powershell
node scripts/research/rea-guardian/windows-fixture/run-guest.mjs --in-disposable-guest
```

The runner compiles the fixed sources in a fresh directory, launches each case with a minimal environment, and prints the location of its local evidence. Each case has its own challenge, stdout, stderr and result record. The Windows runner and the Linux verifier both check the PID and exact creation FILETIME for each witnessed root, leaf and sentinel. Windows can reuse a PID between cases. If both values recur, the evidence cannot distinguish the two process instances and the suite fails verification. Exit 0 requires observed cleanup in eight cases and an explicit unknown leaf outcome in the observer-loss control. An unexpected outcome stops the runner with exit 2.

Every completed case records a live sentinel in its final observation of the tree. The controller then stops its own sentinel through the original process handle. The separate `sentinel-teardown` record must match the sentinel's PID and creation FILETIME, confirm that Windows accepted the termination request, and report exit code 49. In the observer-loss case this confirms sentinel cleanup while the leaf outcome stays unknown.

For each controller invocation, the Windows runner measures the time from just before launch until the process call returns, using its own monotonic clock. It records `runnerElapsedMs` in `cases.json`, rounded up to the next whole millisecond. Both verifiers require that interval to cover the controller's final `elapsedMs`. The outer interval includes process startup and return overhead.

The runner checkpoints `cases.json` before each controller starts and after it verifies the result. If the runner exits partway through a case and its directory survives, the last complete receipt retains earlier results, marks the interrupted case `unknown` and leaves later cases `not-run`. If a case fails and its failure receipt cannot be saved, the runner writes both errors and the case name to stderr. A partial receipt can be inspected alongside the available streams. Passing the Linux check still requires the complete nine-case archive.

| Case | Action | Required observation |
| --- | --- | --- |
| `close` | Send the exact close request after readiness. | Guardian acknowledges close and exits successfully. Both tree processes exit. Sentinel survives. |
| `repeat-close` | Send two sequential close requests to the same guardian. Send the second only after observing the root and leaf exit and the sentinel survive. | The guardian releases its handles on the first request. Both replies echo their own request nonce and return the same release receipt. The sentinel is still alive after the guardian exits. |
| `parent-exit` | Ask the root to exit first and record its acknowledgment on the root's verified pipe. | The observer waits for the original root handle to signal, confirms the leaf is still alive and reads the root's cooperative exit code (23) from that handle. After Job cleanup it observes the leaf exit and the sentinel survive. |
| `guardian-death` | Capture a read-only witness to the live guardian, then terminate the guardian through the controller's original process handle. | Windows accepts the controller's termination request, and both handles report exit code 47 for the same guardian PID and creation FILETIME. The observer then sees the root and leaf exit and the sentinel survive. It holds no Job handle. |
| `cancel-before-leaf` | Keep the root waiting for permission to start the leaf. Read Job membership before sending `CANCEL`. | The Job has exactly one active member, the witnessed root PID. After cancellation the cumulative count is still one and the active count is zero. The controller observes the original root exit and the unrelated sentinel survive. |
| `cancel-after-ready` | Read the guardian's Job counts and complete member PID list while the root, leaf and sentinel are alive, then send `CANCEL`. | The list includes the witnessed root and leaf and excludes the sentinel. The cumulative count stays the same through cancellation, the active count falls to zero and the controller observes the original root and leaf exit while the sentinel survives. |
| `blocked-input` | Send the first byte of a close request. Keep the input open after the guardian acknowledges that byte. | At least one second after acknowledgment, the controller observes the guardian, root, leaf and sentinel still alive with the request incomplete. It then observes watchdog exit code 124 at least 30 seconds after the controller started. Within five seconds of observing that exit, it confirms root and leaf exit, sentinel survival and final cleanup. |
| `observer-loss` | Dispose the leaf's read-only witness handle after readiness, then close the guardian normally. | The root exits and the sentinel survives. Reading the disposed handle fails. The controller records the leaf outcome as unknown and exits 4 after cleanup. |
| `stale-leaf-identity` | Offer the observer the live leaf PID with a creation time one Windows FILETIME tick earlier than its verified birth. | The observer rejects the claim and reports the kernel's actual creation time. The original root, leaf and sentinel are still alive before normal cleanup. This simulates a stale identity with a live PID. |

The first startup-cancellation trial reported two processes ever assigned to the Job and zero active at cleanup. That run remains unknown because the second process was unidentified. The root uses a named pipe for all communication and now launches without a console. Each trial must still establish exactly one total process before startup cancellation can pass. [Initial cancellation run](https://github.com/juniper234/anti-bla/actions/runs/46413091065) · [Windows process creation flags](https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags)

For cancellation after readiness, `ready-job-members` records the PIDs returned for the guardian's own Job in ascending order. The list must fit the six-PID fixture record and agree with the active count. The guardian checks that both cumulative and active counts stayed stable across the query. Any additional member is recorded by PID only. Earlier count-only receipts remain evidence of the counts observed in those runs. [Windows Job process ID list](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_process_id_list)

The current matrix covers a benign fixture in one Windows environment. Production REA admission still needs loaded-image and entrypoint binding, independent environment qualification, controller or witness loss, cancellation during startup, blocked I/O, and genuine two-pin provider tests. A serialized transcript cannot authorize a provider or a benchmark result.

## GitHub-hosted fixture QA

A push to `qa/windows-fixed-tree` schedules the fixture cases in one GitHub-hosted Windows x64 VM with a ten-minute job timeout. The job checks the source revision, records the runner image version and builds in a fresh runner temp directory. All fixture roles use the same executable. Before the tree starts, the job checks an effective outbound firewall block for that image. Checkout uses read-only repository access and disables credential persistence. The fixed tree receives only the Windows and temporary directory variables. It runs with the runner account's filesystem permissions inside the disposable VM.

The workflow log includes the build receipt, per-case observations and summary as Base64 records. A reviewer can decode each record and check it against the run ID, attempt and commit shown in the same log. If the run loses its log or a case lacks its final observation, that case stays unknown. The workflow does not tag a release.

After the Windows job ends, a separate Linux job downloads its receipts. It compares the five C# source hashes with its own checkout, verifies the run identity and replays the transcripts against their case-specific challenges and stream hashes. Rerunning only the Linux job checks the archive from the original Windows attempt. A new Windows run publishes its own attempt number and archive. The evidence archive is retained for 30 days. To reproduce its checks from the same commit, extract the archive and pass the Windows attempt number:

```text
node scripts/research/rea-guardian/windows-fixture/verify-evidence.mjs <directory> <run-id> <windows-attempt> <commit>
```

The [first live run](https://github.com/juniper234/anti-bla/actions/runs/46391432383) recorded all three cases on Windows Server 2022 image `20261123.376.1`. In the parent-exit case the witness observed the leaf still alive after its parent exited. In all three cases it observed the tree exit and the unrelated sentinel survive. The build and case receipts agreed on the fixture digest. The archive contains receipts and transcripts, so the executable digest is a value reported by the Windows producer.
