# namespace-shuttle

Cross-session data transfer via Object Manager namespace bridging.

Transfers arbitrary data (up to 4 MB) between Windows sessions without
touching the filesystem, the network stack, or any IPC mechanism that
EDR minifilters or kernel ETW providers typically instrument. The data
channel is a pagefile-backed named section in the Global BaseNamedObjects
(BNO) namespace, synchronized by a transient named event pair.

## Primitive chain

The transfer relies on chaining four under-documented Object Manager
behaviors:

1. **Shadow directory creation** -- `NtCreateDirectoryObjectEx` with
   `ShadowDirectoryHandle` creates a private directory object whose
   lookups fall through to the shadow target when a name is not found
   locally. By shadowing `\BaseNamedObjects\Global\`, the BOF creates
   an overlay namespace that appears as a subdirectory of a session's
   BNO but whose objects resolve to Global BNO entries.

2. **Symbolic link planting** -- `NtCreateSymbolicLinkObject` inside the
   shadow directory creates name aliases that the Object Manager resolves
   transparently. The resolver path (`ObpLookupDirectoryEntry` ->
   `ObpProcessShadow` -> `ObpLookupSymbolicLink`) is walked internally
   by the kernel's name resolution logic.

3. **Pagefile-backed named sections** -- Named sections in
   `\BaseNamedObjects\Global\` created with `SEC_COMMIT` carry data
   across session boundaries without producing any file I/O callbacks.
   No file mapping is involved; the section is backed by the pagefile.

4. **Transient event synchronization** -- Named events in Global BNO
   provide a rendezvous handshake (ready / done). Both events and all
   other kernel objects are closed and destroyed immediately after the
   transfer completes, leaving no persistent objects.

## Usage

The BOF has two modes, selected by the first argument.

### Send mode (mode 0)

Writes payload data to a named section in Global BNO, sets up the
namespace bridge to the target session, signals readiness, and waits
for the receiver to acknowledge.

```
bof_exec namespace_shuttle.x64.o 0 <target_session_id> <shared_key> <payload_file>
inline-execute /path/to/namespace_shuttle.x64.o 0 <target_session_id> <shared_key> <payload_file>
```

Arguments (packed as Beacon data):

| Position | Type  | Description                              |
|----------|-------|------------------------------------------|
| 1        | short | Mode: `0` (send)                         |
| 2        | int   | Target session ID (e.g. 1, 2)            |
| 3        | int   | Shared key (any 32-bit integer)          |
| 4        | bin   | Payload bytes (max 4 MB)                 |

### Receive mode (mode 1)

Opens the named section and events by key-derived names, waits for
the sender's ready signal, reads the section contents, and outputs
the data via `BeaconOutput`.

```
bof_exec namespace_shuttle.x64.o 1 <shared_key>
inline-execute /path/to/namespace_shuttle.x64.o 1 <shared_key>
```

Arguments (packed as Beacon data):

| Position | Type  | Description                              |
|----------|-------|------------------------------------------|
| 1        | short | Mode: `1` (recv)                         |
| 2        | int   | Shared key (must match sender)           |

### Timeout

Both sender and receiver time out after 30 seconds if the counterpart
does not respond. The sender's timeout is non-fatal (data was already
written to the section).

## Build

Requires MinGW-w64 (x86_64 cross-compiler). The Makefile expects the
toolchain at `C:/msys64/mingw64/bin/`.

```
make            # builds namespace_shuttle.x64.o
make verify     # runs OPSEC checks (CRT helpers, DFR symbols, strings)
make clean      # removes build artifacts
```

The build strips all local symbols with `objcopy --strip-unneeded`.

## Supported Windows versions

- Windows 10 (all builds), x64
- Windows 11 (all builds), x64
- Windows Server 2016 and later, x64

`NtCreateDirectoryObjectEx` with shadow directory support is present
from NT 6.0 onward. The Hell's Hall SSN resolution expects the ntdll
stub layout found in Windows 10+ builds. x86 (32-bit) is not supported.

## Telemetry and OPSEC profile

### ETW-TI kernel events generated

No events from the high-priority ETW-TI family fire during operation:

| ETW-TI event        | Status       | Reason                                     |
|---------------------|--------------|--------------------------------------------|
| ALLOCVM_REMOTE      | Not fired    | No remote memory allocation                |
| WRITEVM_REMOTE      | Not fired    | No remote memory write (local section map) |
| PROTECTEXECVM       | Not fired    | No page protection changes to RX/RWX       |
| SetContextThread    | Not fired    | No thread context manipulation             |
| QueueApcThread      | Not fired    | No APC queuing                             |
| MapViewRemote       | Not fired    | All section maps target the current process |

All memory operations are local to the calling process. The sender maps
the section RW into its own address space, writes the data, and unmaps.
The receiver maps the same section RO into its own address space. No
cross-process memory operations occur.

General kernel ETW providers (outside the ETW-TI family) may log
Object Manager events for section, event, directory, and symbolic link
object creation. The volume and detail of these events depend on the
specific EDR product's kernel provider configuration.

### Minifilter IRPs generated

None. The BOF performs zero file I/O. Data is carried entirely through
pagefile-backed section objects. No `IRP_MJ_CREATE`, `IRP_MJ_READ`, or
`IRP_MJ_WRITE` callbacks fire.

### Kernel callbacks triggered

| Callback                          | Triggered | Notes                              |
|-----------------------------------|-----------|------------------------------------|
| ObRegisterCallbacks               | Possible  | May fire on Section/Event handle creation depending on EDR registration. Access masks are visible (see below) |
| PsSetCreateProcessNotifyRoutine   | No        | No process creation                |
| PsSetCreateThreadNotifyRoutine    | No        | No thread creation                 |
| PsSetLoadImageNotifyRoutine       | No        | No image loading                   |
| CmRegisterCallback                | No        | No registry operations             |

### Handle access masks used

| Object type    | Operation | Access mask                                  | Value        |
|----------------|-----------|----------------------------------------------|--------------|
| Section        | Create    | SECTION_ALL_ACCESS                           | 0x000F001F   |
| Section        | Open/read | SECTION_MAP_READ                             | 0x0004       |
| Event          | Create    | EVENT_ALL_ACCESS                             | 0x001F0003   |
| Event          | Open      | EVENT_MODIFY_STATE, SYNCHRONIZE              | 0x00100002   |
| Directory      | Create    | DIRECTORY_ALL_ACCESS                         | 0x000F000F   |
| Symbolic Link  | Create    | SYMBOLIC_LINK_ALL_ACCESS                     | 0x000F0001   |

The sender uses SECTION_ALL_ACCESS when creating the section. The
receiver opens with the minimal SECTION_MAP_READ. Event open uses
only EVENT_MODIFY_STATE and SYNCHRONIZE.

### User-mode hook status

All NT API calls are dispatched through indirect syscalls. SSN
resolution uses the Hell's Hall method (with Tartarus Gate fallback).
The `syscall; ret` instruction sequence is executed from a legitimate
address within ntdll.dll. Return addresses are spoofed to point within
ntdll. User-mode inline hooks on ntdll stubs are not hit.

No DFR symbols (`NTDLL$...`) remain in the COFF object. All module
and export resolution is performed via PEB walk with DJB2 hashing,
leaving zero string residue in the binary. Syscall table entries are
zeroed after use to reduce memory forensic artifacts.

### Known detection surface

**Object enumeration.** During the transfer window (up to 30 seconds),
the named section, events, shadow directory, and symbolic links are
visible in `\BaseNamedObjects\Global\` to any tool that enumerates
the Object Manager namespace (WinObj, System Informer, kernel drivers
using `ObOpenObjectByName`). Object names follow the pattern
`ns_<8hex>_s`, `ns_<8hex>_r`, `ns_<8hex>_d`, `ns_<8hex>_dir`. All
objects are destroyed when handles are closed after transfer.

**Sigma rules.** No existing public Sigma rules target Object Manager
namespace bridging via shadow directories or the specific syscall
combination used here. Potential custom detection approaches:

- Monitor for `NtCreateDirectoryObjectEx` calls from non-system
  processes (this API is rarely called by user applications)
- Correlate rapid creation of named sections + events + directory
  objects + symbolic links in Global BNO from a single process
- Flag processes that create objects in `\BaseNamedObjects\Global\`
  with the `ns_` naming pattern
- Kernel ETW tracing of `ObCreateObject` for `Type == Directory` with
  a non-null `ShadowDirectory` parameter

**Memory provenance.** The BOF code itself runs in MEM_PRIVATE
(heap-allocated by the COFF loader). This is visible to memory
provenance scanners (Moneta, vmemscan) as unbacked executable memory.
This is a structural property of all BOFs and is not specific to this
one.


## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
