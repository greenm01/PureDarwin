# Signals to other processes

Strict version 13 accepts `(deny signal (target others))`.
The kernel compares the target with the signal's instigator or,
when there is no separate instigator, with the caller. The denial
matches every other process, including one in the same sandbox.
A self signal follows the remaining rules. The compiler rejects
grants to `others`. This is a conservative PureDarwin interpretation.

On Apple silicon, build the policy test, launcher and guest program.

```sh
out=$(mktemp -d)
lib=src/Libraries/libsandbox
cc -I"$lib" "$lib/sbpl.c" src/Tests/sandbox/signal_policy.c -o "$out/signal-policy"
cc -I"$lib" "$lib/sbpl.c" src/Userspace/CLI/System/sandbox-exec/sandbox-exec.c \
  -o "$out/test-sandbox"
cc src/Tests/sandbox/signal_guest.c -o "$out/signal-guest"
"$out/signal-policy"
```

Copy the binaries to the root of a disposable PureDarwin guest with
the matching Sandbox extension. Run `/signal-policy` and
`/signal-guest /test-sandbox`. The guest uses signal zero to check
permission without delivery. Each profile checks self, the test's
outside parent and a parent in the inherited sandbox. The control
must allow all three. The new denial must allow only self under an
allow default, and must not override a separate self denial.
