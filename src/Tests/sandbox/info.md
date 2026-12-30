# Process information across sandbox boundaries

Strict version 12 accepts one wildcard form.

```scheme
(deny process-info* (require-not (target same-sandbox)))
```

The restriction applies to every query XNU sends to
`mpo_proc_check_proc_info` and to code signature reads through
`mpo_proc_check_get_cs_info`. It denies queries about processes
outside the installed profile, including processes with no sandbox.
A fork inherits the same profile. Identical policy text alone does
not establish membership. PID enumeration has no individual target.
Deny the entire request, including a request for the buffer size.

For a target inside the profile, PIDINFO retains its existing rules.
Other queries follow the profile default. The wildcard cannot grant
access or cancel a narrower denial. The guest checks six operations. Other XNU
interfaces have their own policies. For example, coalition enumeration and
foreground hardware eligibility use separate paths.

Build and run the policy test on Apple silicon.

```sh
out=$(mktemp -d)
lib=src/Libraries/libsandbox
cc -I"$lib" -Isrc/Kernel/Extensions/Core/Sandbox "$lib/sbpl.c" \
  src/Tests/sandbox/info_policy.c -o "$out/info-policy"
cc -I"$lib" "$lib/sbpl.c" src/Userspace/CLI/System/sandbox-exec/sandbox-exec.c \
  -o "$out/test-sandbox"
cc src/Tests/sandbox/info_guest.c -o "$out/info-guest"
"$out/info-policy"
```

Copy the three binaries to the root of a disposable PureDarwin guest
running the matching kernel. Run `/info-policy` and
`/info-guest /test-sandbox`. The test requests a PID list size,
names its own thread, and reads short process records, private pipe
metadata, resource usage and code signature status. Queries name
only the test process and its parents. The six profiles include
allow and deny defaults, the PIDINFO exception and an explicit
PIDINFO denial. Each sandbox refusal must return `EPERM`.
