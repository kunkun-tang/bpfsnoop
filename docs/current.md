<!--
 Copyright 2026 Liang Tang.
 SPDX-License-Identifier: Apache-2.0
-->

# The current task

`--filter-arg`, `--output-arg` and `--read` expressions can use `current`, like
the kernel's `current`: the `struct task_struct *` of the task the traced
function runs in. Its fields come from the running kernel's BTF:

```
$ bpfsnoop -k security_file_open --filter-comm cat \
    --output-arg 'str(current->comm)' \
    --output-arg 'current->cred->uid.val' \
    --output-arg 'str(current->real_parent->comm)'
← security_file_open args=((struct file *)file=0xffff88857271d380) retval=(int)0 cpu=33 process=(322963:cat) ...
Arg attrs: (array(char[16]))'str(current->comm)'="cat", (uid_t)'current->cred->uid.val'=0x39285/234117, (array(char[16]))'str(current->real_parent->comm)'="bash"
```

`current` doesn't depend on the params of the traced functions, so an
expression that uses only `current` applies to all of them, e.g.
`--filter-arg 'current->tgid == 1234'`. With kprobe.multi, expressions can use
`current` besides the typed argument.

A param named `current` hides it, like a local variable in C. In `--read`,
`current` is bpfsnoop's own task.

`current` comes from `bpf_get_current_task()`, which every kernel bpfsnoop
supports has.
