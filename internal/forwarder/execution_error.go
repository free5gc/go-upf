package forwarder

import (
	"fmt"
	"strings"
)

// RuleType identifies the datapath rule involved in an execution failure.
// PFCP-specific Rule ID Type values are mapped at the protocol boundary.
type RuleType uint8

const (
	RuleTypeUnknown RuleType = iota
	RuleTypePDR
	RuleTypeFAR
	RuleTypeQER
	RuleTypeURR
	RuleTypeBAR
)

func (r RuleType) String() string {
	switch r {
	case RuleTypePDR:
		return "PDR"
	case RuleTypeFAR:
		return "FAR"
	case RuleTypeQER:
		return "QER"
	case RuleTypeURR:
		return "URR"
	case RuleTypeBAR:
		return "BAR"
	default:
		return "rule"
	}
}

// RuleFailure describes one failed datapath operation.
type RuleFailure struct {
	RuleType  RuleType
	RuleID    uint32
	Operation OpType
	Err       error
}

// ExecutionError preserves the primary rule failure and any failures observed
// while compensating already-applied operations. The primary failure is always
// first; rollback failures follow in execution order.
type ExecutionError struct {
	Failures []RuleFailure
}

func newExecutionError(operation OpType, ruleType RuleType, ruleID uint32, err error) *ExecutionError {
	return &ExecutionError{Failures: []RuleFailure{{
		RuleType: ruleType, RuleID: ruleID, Operation: operation, Err: err,
	}}}
}

func (e *ExecutionError) Error() string {
	if e == nil || len(e.Failures) == 0 {
		return "datapath execution failed"
	}
	parts := make([]string, 0, len(e.Failures))
	for _, failure := range e.Failures {
		parts = append(parts, fmt.Sprintf("%s %s[%#x] failed: %v",
			failure.Operation, failure.RuleType, failure.RuleID, failure.Err))
	}
	return strings.Join(parts, "; ")
}

// Unwrap preserves all underlying netlink errors for errors.Is/errors.As.
func (e *ExecutionError) Unwrap() []error {
	if e == nil {
		return nil
	}
	errs := make([]error, 0, len(e.Failures))
	for _, failure := range e.Failures {
		if failure.Err != nil {
			errs = append(errs, failure.Err)
		}
	}
	return errs
}

// FirstFailure returns the primary operation failure reported by the backend.
func (e *ExecutionError) FirstFailure() (RuleFailure, bool) {
	if e == nil || len(e.Failures) == 0 {
		return RuleFailure{}, false
	}
	return e.Failures[0], true
}

// HasRollbackFailure reports whether compensation failed after the primary
// operation error, leaving kernel state potentially inconsistent.
func (e *ExecutionError) HasRollbackFailure() bool {
	if e == nil {
		return false
	}
	for _, failure := range e.Failures {
		if failure.Operation == OpRollback {
			return true
		}
	}
	return false
}

func (e *ExecutionError) appendRollback(failures []RuleFailure) {
	if e != nil {
		e.Failures = append(e.Failures, failures...)
	}
}
