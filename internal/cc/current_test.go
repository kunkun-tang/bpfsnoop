// Copyright 2026 Liang Tang.
// SPDX-License-Identifier: Apache-2.0

package cc

import (
	"bytes"
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"

	"github.com/bpfsnoop/bpfsnoop/internal/test"
)

func TestAnalyzeExprCurrent(t *testing.T) {
	for _, tt := range []struct {
		expr    string
		vars    []string
		current bool
	}{
		{expr: "current->pid", current: true},
		{expr: "str(current->comm)", current: true},
		{expr: "skb->len + current->pid", vars: []string{"skb"}, current: true},
		{expr: "skb->len", vars: []string{"skb"}},
	} {
		t.Run(tt.expr, func(t *testing.T) {
			analysis, err := AnalyzeExpr(tt.expr)
			test.AssertNoErr(t, err)
			test.AssertEqualSlice(t, analysis.Vars, tt.vars)
			test.AssertEqual(t, analysis.Current, tt.current)
		})
	}
}

// specWithoutTask returns a BTF spec with no struct task_struct.
func specWithoutTask(t *testing.T) *btf.Spec {
	t.Helper()

	b, err := btf.NewBuilder([]btf.Type{&btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}}, nil)
	test.AssertNoErr(t, err)
	raw, err := b.Marshal(nil, nil)
	test.AssertNoErr(t, err)
	spec, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	test.AssertNoErr(t, err)
	return spec
}

func TestEvaluateCurrent(t *testing.T) {
	t.Run("current task", func(t *testing.T) {
		c := prepareCompiler(t)

		val := prepareExprVal(t, c, CurrentName)
		test.AssertTrue(t, val.isMaterialized())
		test.AssertEqual(t, val.reg, asm.R8)
		test.AssertEqualSlice(t, c.insns, asm.Instructions{
			asm.FnGetCurrentTask.Call(),
			asm.StoreMem(asm.RFP, -8, asm.R0, asm.DWord),
			asm.LoadMem(asm.R8, asm.RFP, -8, asm.DWord),
		})

		ptr, ok := val.btf.(*btf.Pointer)
		test.AssertTrue(t, ok)
		strct, ok := ptr.Target.(*btf.Struct)
		test.AssertTrue(t, ok)
		test.AssertEqual(t, strct.Name, "task_struct")
	})

	t.Run("registers in use", func(t *testing.T) {
		c := prepareCompiler(t)
		c.regalloc.registers[asm.R0] = true
		c.regalloc.registers[asm.R1] = true

		_ = prepareExprVal(t, c, CurrentName)

		// R0 and R1 are saved around the call. Restoring R0 overwrites the
		// result, so it waits on the stack.
		test.AssertEqualSlice(t, c.insns, asm.Instructions{
			asm.StoreMem(asm.RFP, -24, asm.R0, asm.DWord),
			asm.StoreMem(asm.RFP, -16, asm.R1, asm.DWord),
			asm.FnGetCurrentTask.Call(),
			asm.StoreMem(asm.RFP, -8, asm.R0, asm.DWord),
			asm.LoadMem(asm.R1, asm.RFP, -16, asm.DWord),
			asm.LoadMem(asm.R0, asm.RFP, -24, asm.DWord),
			asm.LoadMem(asm.R8, asm.RFP, -8, asm.DWord),
		})
	})

	t.Run("param named current", func(t *testing.T) {
		c := prepareCompiler(t)
		c.vars = append(c.vars, CurrentName)
		c.btfs = append(c.btfs, getU32Btf(t))

		val := prepareExprVal(t, c, CurrentName)
		test.AssertTrue(t, val.isPending())
		test.AssertEmptySlice(t, c.insns)
	})

	t.Run("no struct task_struct", func(t *testing.T) {
		c := prepareCompiler(t)
		c.krnlSpec = specWithoutTask(t)

		_, err := c.evaluateCurrent()
		test.AssertErrContains(t, err, "failed to find struct task_struct")
	})

	t.Run("no register", func(t *testing.T) {
		c := prepareCompiler(t)
		for reg := asm.R0; reg <= asm.R9; reg++ {
			c.regalloc.registers[reg] = true
		}

		_, err := c.evaluateCurrent()
		test.AssertIsErr(t, err, ErrRegisterNotEnough)
	})
}

func TestCompileCurrent(t *testing.T) {
	hasCurrentCall := func(insns asm.Instructions) bool {
		for _, ins := range insns {
			if ins.IsBuiltinCall() && ins.Constant == int64(asm.FnGetCurrentTask) {
				return true
			}
		}
		return false
	}

	t.Run("filter", func(t *testing.T) {
		insns, err := CompileFilterExpr(CompileExprOptions{
			Expr:      "current->pid == 1",
			LabelExit: "__label_exit",
			Spec:      testBtf,
			Kernel:    testBtf,
		})
		test.AssertNoErr(t, err)
		test.AssertTrue(t, hasCurrentCall(insns))
	})

	for name, mode := range map[string]MemoryReadMode{
		"output, probe read": MemoryReadModeProbeRead,
		"output, core read":  MemoryReadModeCoreRead,
	} {
		t.Run(name, func(t *testing.T) {
			res, err := CompileEvalExpr(CompileExprOptions{
				Expr:           "current->comm",
				LabelExit:      "__label_exit",
				Spec:           testBtf,
				Kernel:         testBtf,
				MemoryReadMode: mode,
			})
			test.AssertNoErr(t, err)
			test.AssertTrue(t, hasCurrentCall(res.Insns))
			arr, ok := btf.UnderlyingType(res.Btf).(*btf.Array)
			test.AssertTrue(t, ok)
			test.AssertEqual(t, arr.Nelems, uint32(16))
		})
	}
}
