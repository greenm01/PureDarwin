# Task port denials

On Apple silicon, build the tests and the launcher from the root
of the PureDarwin checkout.

```sh
out=$(mktemp -d)
lib=src/Libraries/libsandbox
cc -I"$lib" "$lib/sbpl.c" src/Tests/sandbox/ports_policy.c -o "$out/ports-policy"
cc -I"$lib" "$lib/sbpl.c" src/Userspace/CLI/System/sandbox-exec/sandbox-exec.c \
  -o "$out/test-sandbox"
cc src/Tests/sandbox/ports_guest.c -o "$out/ports-guest"
"$out/ports-policy"
```

Copy these binaries to the root of a disposable PureDarwin guest with
the matching Sandbox extension. Run the two tests inside that guest.

```sh
/ports-policy
/ports-guest /test-sandbox
```

The strict compiler accepts unconditional denials of the control, name,
inspect and read task ports. It rejects explicit grants and filtered
rules. Each new denial also applies to processes that inherit the same
sandbox. The existing restriction on requests outside the sandbox
remains in effect.

The guest test creates a child inside the test profile. Its parent
requests each port for that child and immediately releases any returned
right. It checks the version 6 control, the four combined denials and
four individual denials. The guest uses the BSD system calls for read
and inspect because its libSystem lacks the inspect wrapper. These
checks exercise acquisition by PID. They do not exercise token conversion
or task exposure.
