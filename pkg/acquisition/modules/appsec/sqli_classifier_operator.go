package appsecacquisition

import (
	"fmt"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"

	"github.com/crowdsecurity/crowdsec/pkg/exprhelpers"
	"github.com/crowdsecurity/crowdsec/pkg/sqlidetect"
)

// sqliClassifierOperator is ClassifierIsSQLI as a coraza operator:
//
//	SecRule ARGS "@classifierDetectSQLi sqli-v1.bin" "id:1,deny"
//
// The argument names a model like the helper does, relative to the data dir's
// models/ folder.
const sqliClassifierOperator = "classifierDetectSQLi"

type sqliClassifier struct {
	// resolved once: a reload builds new engines, so this engine keeps scoring
	// with the model it was built with
	model *sqlidetect.Model
}

var _ plugintypes.Operator = (*sqliClassifier)(nil)

func newSQLIClassifier(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	name := strings.TrimSpace(options.Arguments)
	if name == "" {
		return nil, fmt.Errorf("@%s needs a model name", sqliClassifierOperator)
	}

	model, ok := exprhelpers.SQLIClassifier(name)
	if !ok {
		return nil, fmt.Errorf("@%s: model %q is not loaded (it must be in the data of an appsec-rule, with type %s)",
			sqliClassifierOperator, name, exprhelpers.SQLIClassifierDataType)
	}

	return &sqliClassifier{model: model}, nil
}

func (o *sqliClassifier) Evaluate(_ plugintypes.TransactionState, value string) bool {
	return o.model.IsInjection(value)
}
