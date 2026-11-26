# iQOO Pad Ultra (DPD2605 / iPA2691) 6.18.21 support

## The supplied image

The device currently boots slot `_a` with **6.18.21 / Android 17**:

```text
6.18.21-android17-5-gcea11336439a-abogki554936751-4k
vivo/DPD2605/DPD2605:17/CP2A.260605.016_V000L1/261019195401:user/release-keys
```

`boot_a` cannot be read by `adb shell` (vivo gives shell no `disk` group) and
the bootloader is locked.

## 6.18.21 build (currently running, slot a)

CVE status: **unpatched** (`posixtimer_exec` ABSENT, patch level 2026-09-01;
fix is in 6.18.54). Full OTA `20261105052220…75a57be.zip` is
`DPD2605_A_17.0.14.9.W10` and carries the same kernel, so its `boot.img` is a
valid match:

- boot.img: 67,108,864 B, SHA-256
  `b79670c2a3c50492404ff5c34fc6401a650cad5a40eb3fd6a963963ffc7ce41`
- kernel: 43,203,072 B, SHA-256
  `1c7c40c295f79e5cd744ce633141b11c4cce283eb3af18f176d51d46dee9df81`
- `kallsyms`: `n=143639`, `monotonic=OK`
- BTF: `k_itimer=0x180 it=0xe0`, `task_struct=0x1280 cred=0x908`,
  `cred=0xb8 uid=0x8`, `selinux_state=0x70 enforcing=0x0`,
  `tracepoint=0x48 funcs=0x38`

Recovered values now used by the profile:

```text
timer site 0xffffffc0803dd118 (low21 0x1dd118, do_timer_create+0xb4)
copy  site 0xffffffc080212f18 (low21 0x12f18, copy_process+0x138)
cred  site 0x13a654
selinux 0xffffffc082999670   panic 0xffffffc0826ebf10
root_user 0xffffffc0827113f0 init_user_ns 0xffffffc082711140
init_ucounts 0xffffffc082712f88 init_groups 0xffffffc082712ac8
modules 0xffffffc0827986b8  __tracepoint_sys_exit 0xffffffc0828a5fa0
kprobe_table 0xffffffc082970e40  module_notify_list 0xffffffc0827986c8
load_module+8 0xffffffc0805669ec  reserve_module_tags+0x240 0xffffffc080abd190
trace_module_notify+0x1f4 0xffffffc0805cf8b0 / 0xffffffc0805dde50
kptr_restrict 0xffffffc0826fd9c0
```

## Runtime findings (2026-11-24, gate route)

- Static timer site must be the image address `0xffffffc0803dd118`
  (window 1); using only the low21 in window 0 shifted every data write by
  2 MB and rebooted.
- `real_cred` (`task+0x900`) must point at the fake cred as well as `cred`
  (`task+0x908`), otherwise vklp SIGKILLs the child on wake.
- `__tracepoint_sys_exit` **and** `__tracepoint_sched_process_exit` funcs are
  zeroed before waking the child; both read back 0.
- `selinux_state` write succeeds (`getenforce` becomes Permissive).
- The child now survives and reports uid/euid 0.
- With the persistent log, warnings no longer reboot (early
  `panic_on_warn=0` / `panic_on_oops=0` in the worker). The worker binds the
  KO and the parent stays as holder.
- Remaining blocker: `finit_module(fd, "", IGNORE_MODVERSIONS|IGNORE_VERMAGIC)`
  returns `-ENOEXEC`; dmesg shows the module dying in
  `module_finalize -> apply_alternatives_module` (`Tainted: [D]`). The gate and
  cred chain are done; the KSU KO's alternatives/relocation patching for this
  vendor build is the open item.
- `ksud insmod` instead sleeps in `module_patient_check_exists` waiting for a
  COMING module left by an earlier hung attempt; direct `finit_module` avoids
  that wait.
- Runtime logs are appended to `/data/local/tmp/shark-run.log`
  (`PYB110_LOGFILE`) so a reboot does not lose them. `/sdcard` via FUSE
  produced a zero-filled file, so the internal file is used instead.

