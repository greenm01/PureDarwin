# A program grant for one installed sandbox

Strict version 14 accepts one program-file filter. It takes no arguments.
The launcher selects the file when installing the profile.

```scheme
(allow file-read* process-exec* file-map-executable (program-file))
```

The compiled rule carries no authority. On the development kernel,
`sandbox-exec -G` opens the absolute command with `O_NOFOLLOW` and
`O_CLOEXEC` before applying the profile. It passes the descriptor to
`SB_CALL_SET_PROGRAM_PROFILE`. The kernel requires a regular file on a
case-sensitive volume and a single matching rule. The launcher
requires a written acknowledgement and checks that it is sandboxed
before starting the command. The default invocation issues no grant.

The rule matches reads and execution only when the live vnode, its
generation and its path still match the installed grant. Rule order
and set-ID restrictions still apply. This is a file identity check.
It does not pin file contents or implement a separate executable
mapping policy. Use a trusted program and directory. The native
interface is separate from Apple's extension tokens.

A fork inherits the sandbox. A member may retire its shared grant
using `SB_CALL_RETIRE_PROGRAM` with a pointer to a zeroed `uint32_t`.
Require success and `SB_PROGRAM_ACK`. Retirement prevents future
matches of that rule. It leaves running code, open descriptors and
other rules alone. A repeated retirement returns `ENOENT`. Only a
fresh installation can bind another program.

For a single process, install the same arguments with
`SB_CALL_SET_SINGLE_PROGRAM`. This call also requires a zeroed
acknowledgement field on entry and `SB_PROGRAM_ACK` on success.
An older kernel may return success without writing the field.
In that case the launcher must stop before execution.

The single-process restriction belongs to the installed profile.
In the guest, verify that `fork` and `posix_spawn` both fail with
`EPERM` while the selected file is readable. Retire the grant and
repeat both checks. Opening the file must now fail too. Keep the
inheritance check below on the original installation call.

## Run the checks

On Apple silicon, from the root of the checkout, build the following
files for a disposable ARM64 guest.

```sh
out=$(mktemp -d)
lib=src/Libraries/libsandbox
cc -I"$lib" "$lib/sbpl.c" src/Tests/sandbox/program_policy.c -o "$out/program-policy"
cc -I"$lib" "$lib/sbpl.c" src/Userspace/CLI/System/sandbox-exec/sandbox-exec.c \
  -o "$out/test-sandbox"
cc -I"$lib" src/Tests/sandbox/program_guest.c -o "$out/program-guest"
cc src/Tests/sandbox/signal_guest.c -o "$out/signal-guest"
"$out/program-policy"
```

Copy all four binaries to the guest root. The guest test carries its
own policy. Use a kernel built from this checkout. Run
`/program-policy` and `/program-guest /test-sandbox`.
The latter copies the same test binary into a private directory
under names that differ by case and by Unicode normalization. Only
the selected file may run or open for reading. The test also checks
its replacement, its moved name, another executable, an unbound
installation and independent retirement in a second sandbox. Retirement from a fork
must also stop future opens and executions by the parent.
