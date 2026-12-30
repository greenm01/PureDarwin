# Strict process information tests

From the repository root on an Apple silicon Mac, build the policy
test and the two guest executables. Use matching sources for all three.

```sh
out=$(mktemp -d)
lib=src/Libraries/libsandbox
cc -I"$lib" -Isrc/Kernel/Extensions/Core/Sandbox "$lib/sbpl.c" \
  src/Tests/sandbox/pidinfo_policy.c -o "$out/test-policy"
cc -I"$lib" "$lib/sbpl.c" src/Userspace/CLI/System/sandbox-exec/sandbox-exec.c \
  -o "$out/test-sandbox"
cc src/Tests/sandbox/pidinfo_guest.c -o "$out/pidinfo-guest"
"$out/test-policy"
```

The first test exercises the compiler and the same rule selection
function as Sandbox.kext. It runs in user space. To test the MAC
hook, copy all three binaries into the root of a disposable PureDarwin
guest image and boot a kernel collection built with the modified
Sandbox.kext. Run the following commands **inside the guest**.

```sh
/test-policy
/pidinfo-guest /test-sandbox
```

The guest test checks an unrestricted control, a blanket PIDINFO denial,
then exceptions for self and for the same sandbox. A forked child asks
for its parent's short BSD record. Only the same-sandbox exception
should allow that request after the denial. The unsandboxed launcher
is outside the sandbox in all cases.

On a stock guest, check compatibility with the same binaries.

```sh
/test-sandbox -p '(version 1)(allow default)' /pidinfo-guest child yyy
/test-sandbox -p '(version 1)(allow default)(deny process-info-pidinfo)' /pidinfo-guest child nnn
echo "$?"
```

The first command should succeed. The second should exit 71 when
the old kernel refuses profile version 7. The command inside the
second profile must never run.
