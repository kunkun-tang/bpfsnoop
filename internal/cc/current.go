// Copyright 2026 Liang Tang.
// SPDX-License-Identifier: Apache-2.0

package cc

import (
	"fmt"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// CurrentName is the builtin variable for the current task, like the kernel's
// current: the struct task_struct * of the task the traced func runs in. A
// param of the same name hides it.
const CurrentName = "current"

// evaluateCurrent evaluates current to the task from bpf_get_current_task().
// The helper returns a u64, which reads through it handle like a pointer
// param, so current works on kernels without bpf_get_current_task_btf() too.
func (c *compiler) evaluateCurrent() (exprValue, error) {
	task, err := c.krnlSpec.AnyTypeByName("task_struct")
	if err != nil {
		return exprValue{}, fmt.Errorf("%s: failed to find struct task_struct: %w", CurrentName, err)
	}

	// The call clobbers R0-R5, so keep the result on the stack until the
	// registers in use are back, and only then allocate one for it.
	c.pushUsedCallerSavedRegs()
	c.emit(
		asm.FnGetCurrentTask.Call(),
		asm.StoreMem(asm.RFP, -8, asm.R0, asm.DWord),
	)
	c.popUsedCallerSavedRegs()

	reg, err := c.regalloc.Alloc()
	if err != nil {
		return exprValue{}, fmt.Errorf("failed to allocate register for %s: %w", CurrentName, err)
	}
	c.emit(asm.LoadMem(reg, asm.RFP, -8, asm.DWord))

	return newMaterialized(reg, &btf.Pointer{Target: task}), nil
}
