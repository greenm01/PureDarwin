# Strict sysctl reads

Build the compiler test, the guest test and a matching launcher from
the root of the PureDarwin checkout on an Apple silicon Mac.

```sh
out=$(mktemp -d)
lib=src/Libraries/libsandbox
cc -I"$lib" -Isrc/Kernel/Extensions/Core/Sandbox "$lib/sbpl.c" \
  src/Tests/sandbox/sysctl_policy.c -o "$out/sysctl-policy"
cc -I"$lib" "$lib/sbpl.c" src/Userspace/CLI/System/sandbox-exec/sandbox-exec.c \
  -o "$out/test-sandbox"
cc src/Tests/sandbox/sysctl_guest.c -o "$out/sysctl-guest"
"$out/sysctl-policy"
```

Copy the binaries to the root of a disposable PureDarwin guest and
boot a kernel collection with the matching Sandbox.kext. Run these
commands in the guest.

```sh
/sysctl-policy
/sysctl-guest /test-sandbox
```

The policy test checks the compiler and the kernel's rule selection
function in user space. The guest test exercises the MAC hook with
named and numeric requests for both sizes and values. It expects
`EPERM` for denied reads. It also checks a version 6 control and a
profile that combines PIDINFO and sysctl rules. The test writes no
sysctls. Strict compilation still rejects a denial of `sysctl-write`.

For an older kernel use the same binaries. The first command should
succeed and the second should fail at profile installation with status
71 before the child runs.

```sh
/test-sandbox -p '(version 1)(allow default)' /sysctl-guest child yyy
/test-sandbox -p '(version 1)(allow default)(deny sysctl-read)' /sysctl-guest child nnn
echo "$?"
```
