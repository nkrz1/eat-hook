# eat-hook

A small Windows kernel driver that redirects an exported function by editing the Export Address Table (EAT) of a module, without touching the function body.

`eat-hook` finds a module through `ZwQuerySystemInformation(SystemModuleInformation)`, locates the export slot of a function, writes a small `jmp` stub into a free cave in the module image with a CR0.WP toggle, and points the EAT slot at that cave.

The demo is read-only. It resolves the export of one `ntoskrnl.exe` function and looks for a cave, then prints the addresses. It installs no hook.

## How it works

| Step | Call |
| --- | --- |
| Find a module base | `eat_hook::get_module("ntoskrnl.exe")` |
| Find the export slot | `eat_hook::find_eat_slot(Base, "ExAllocatePoolWithTag")` |
| Find a free cave in `.text` / `PAGE` | `eat_hook::find_cave(Base, ".text", sizeof(jmp_shellcode))` |
| Build the 14-byte `FF 25 00 00 00 00 <addr>` stub | `eat_hook::build_jmp(&jmp, Handler)` |
| Install | `eat_hook::create("module.exe", "ExportName", Handler, &Original)` |
| Restore one | `eat_hook::remove(Base, "ExportName")` |
| Restore everything | `eat_hook::remove_all()` |

Writes go through `write_bytes` the same way as `inline-hook` (CR0.WP toggle). The EAT slot only stores an RVA, so the cave must be inside the same module image.

`find_eat_slot` falls back from `Nt*` to `Zw*` and the other way round because many syscalls are exported under one alias only.

`create` zeroes the cave again if the EAT write fails, and `remove_all` restores the EAT first and the cave second.

## Demo

`demo/demo.h`:

1. Gets the base of `ntoskrnl.exe`.
2. Resolves `ExAllocatePoolWithTag` in its EAT.
3. Searches for a cave for the jump stub.
4. Prints all three addresses with `DbgPrint`.

No byte is written and no export is changed by the demo.

## Usage

```cpp
#include "core/eat.h"

static PVOID on_alloc( POOL_TYPE type, SIZE_T size, ULONG tag ) {
    // do something then call the original
    return nullptr;
}

PVOID original = nullptr;
eat_hook::create( "ntoskrnl.exe", "ExAllocatePoolWithTag", ( PVOID )on_alloc, &original );

// unload
eat_hook::remove_all();
```

The handler must call the original through the `original` pointer when it needs the normal behavior. `original` is the real function address, not a copy of its bytes, so it stays valid after the EAT is edited.

## Build

Requirements:

- Visual Studio 2022 or newer with the C++ workload
- Windows Driver Kit (WDK) with kernel headers (`km` folder)
- Windows SDK 10.0.28000.0 (or set `WindowsTargetPlatformVersion` in the `.vcxproj` to your installed WDK version)

Open `eat-hook.vcxproj`, select `Release | x64`, then Build. The output is `x64\Release\eat-hook.sys`.

The `.vcxproj` disables signing and API validation so it builds without a certificate. Sign the driver before you load it.

## Requirements to run it

- **The `.sys` must be signed.** Windows loads a kernel driver only if its signature is valid on the machine (test signing with a test certificate or a real signed driver with an EV / WHQL certificate).
- **The driver must be started as a Windows service.** Register it with the Service Control Manager (`sc create` or `CreateService`) and start it (`sc start` or `StartService`). The SCM loads the `.sys` and calls `DriverEntry`.

Example:

```
sc create eat-hook type= kernel binPath= C:\path\eat-hook.sys
sc start eat-hook
sc stop eat-hook
```

## Test it

1. Build and sign `eat-hook.sys`.
2. Load it with a kernel debugger or the service commands above.
3. Read the debug output (`DbgView`, `WinDbg`, or `DebugView` with the filter set to `eat-hook`).
4. Unload it with `sc stop eat-hook`.

## Notes

- The EAT only covers exported functions. A non-exported function needs an inline hook instead.
- The cave search looks for `0x00` or `0xCC` runs in `.text`. If a module has no free cave, `create` fails and nothing is changed.
- A cave must not be used by two hooks at the same time. `create` takes a separate 14-byte range for each hook.
- `remove_all` must run on unload. A stale EAT entry that points into a removed driver causes a bugcheck on the next call.
- With VBS / memory integrity (HVCI) enabled, image pages are protected at the hypervisor level. Clear CR0.WP then raises a privileged instruction bugcheck. `create` cannot work on such a machine. Check `Win32_DeviceGuard` before you call `create`.
- `write_bytes` disables interrupts and clears CR0.WP. Do not call it from a context that cannot take the latency and never call it with a bad target address.
- Editing the EAT changes a module image. Integrity checks and PatchGuard can detect it. The demo avoids this by not installing a hook.

## Disclaimer

This project is published for education and research only. I am not responsible for what you do with it. I am not responsible for any ban, ban evasion, damage, data loss, system instability or legal consequence caused by using this code or a modified version of it. You load it on your own machine at your own risk and you are responsible for following the law and the terms of any software or service you use it with.
