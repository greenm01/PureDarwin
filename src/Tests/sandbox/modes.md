# Set-ID execution rules

The strict compiler accepts either or both of these denials.

```scheme
(deny process-exec* (file-mode #o2000))
(deny process-exec* (file-mode #o4000))
```

Version 11 stores the two bits separately. They apply to scripts and
executables even on a `nosuid` mount. An allow for a path cannot override
them. The kernel still refuses set-ID execution on mounts that honor
the bits, even when the profile has no mode rule. If a required mode
lookup fails, the kernel refuses execution.

Build the tests and launcher on Apple silicon from the PureDarwin root.

```sh
out=$(mktemp -d)
lib=src/Libraries/libsandbox
cc -I"$lib" -Isrc/Kernel/Extensions/Core/Sandbox "$lib/sbpl.c" \
  src/Tests/sandbox/modes_policy.c -o "$out/modes-policy"
cc -I"$lib" "$lib/sbpl.c" src/Userspace/CLI/System/sandbox-exec/sandbox-exec.c \
  -o "$out/test-sandbox"
cc src/Tests/sandbox/modes_guest.c -o "$out/modes-guest"
"$out/modes-policy"
```

Copy all three binaries to the root of a disposable PureDarwin guest
with the matching Sandbox extension. Run the following commands.

```sh
/modes-policy
/modes-guest /test-sandbox
```

The guest creates a private directory under `/private/tmp`. Its script
uses the test itself as an interpreter and has the caller's UID and GID.
The test checks the mode and ownership before every group of trials.
A denial must return `EPERM`. A successful execution must reach the
interpreter and exit successfully.

Run once on the usual root filesystem and once with a disposable ext4
volume mounted at `/private/tmp` with `nosuid`. Require both
`MODES guest nosuid=0` and `MODES guest nosuid=1`, each followed by
`MODES guest checks passed`. Only the second run distinguishes the
individual rules from the mandatory guard.
