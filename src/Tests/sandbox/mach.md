# Global Mach service prefixes

Build on an Apple silicon Mac from the root of this checkout.

```sh
out=$(mktemp -d)
lib=src/Libraries/libsandbox
cc -I"$lib" "$lib/sbpl.c" src/Tests/sandbox/mach_policy.c -o "$out/mach-policy"
cc -I"$lib" "$lib/sbpl.c" src/Userspace/CLI/System/sandbox-exec/sandbox-exec.c \
  -o "$out/test-sandbox"
cc src/Tests/sandbox/mach_guest.c -o "$out/mach-guest"
"$out/mach-policy"
```

Copy the three programs into the root of a disposable PureDarwin VM
with the matching Sandbox extension. Run these commands in the guest.

```sh
/mach-policy
/mach-guest /test-sandbox
```

The guest test asks the kernel for the calling process's own sandbox
decisions on fictional service names. It exercises lookup, registration,
literal prefix matching, exact exceptions, rule order and the distinction
between global, local and XPC names. It does not register a service or
connect to launchd. An older kernel should reject a profile with a
global prefix before running the command.
