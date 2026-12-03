package appsec

import (
	"fmt"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/conf"
	"github.com/expr-lang/expr/vm"
)

// checkUnknownNames rejects identifiers that are not in the env, a function, a builtin or a let
// variable. expr's checker misses them in call arguments when a patcher is set (the final pass
// reuses the call's type from the patch pass and skips the arguments), so `DropRequest(Typo)`
// would otherwise compile.
func checkUnknownNames(program *vm.Program, opts []expr.Option) error {
	config := conf.CreateNew()
	for _, opt := range opts {
		opt(config)
	}

	v := &unknownNameVisitor{config: config, declared: map[string]bool{}}

	node := program.Node()
	ast.Walk(&node, &letCollector{declared: v.declared})
	ast.Walk(&node, v)

	return v.err
}

type letCollector struct{ declared map[string]bool }

func (c *letCollector) Visit(node *ast.Node) { //nolint:gocritic // signature fixed by expr-lang ast.Visitor interface
	if decl, ok := (*node).(*ast.VariableDeclaratorNode); ok {
		c.declared[decl.Name] = true
	}
}

type unknownNameVisitor struct {
	config   *conf.Config
	declared map[string]bool
	err      error
}

func (v *unknownNameVisitor) Visit(node *ast.Node) { //nolint:gocritic // signature fixed by expr-lang ast.Visitor interface
	id, ok := (*node).(*ast.IdentifierNode)
	if !ok || v.err != nil || id.Value == "$env" || v.declared[id.Value] {
		return
	}

	if _, ok := v.config.Env.Get(&v.config.NtCache, id.Value); ok {
		return
	}

	if _, ok := v.config.Functions[id.Value]; ok {
		return
	}

	if _, ok := v.config.Builtins[id.Value]; ok {
		return
	}

	v.err = fmt.Errorf("unknown name %s", id.Value)
}
