package exprhelpers

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/crowdsecurity/crowdsec/pkg/sqlidetect"
)

// SQLIClassifierDataType marks a SQL injection classifier model for ClassifierIsSQLI.
const SQLIClassifierDataType = "sqli-classifier"

// modelsDir is the data dir subfolder models must be installed in. Helpers
// name models relative to it.
const modelsDir = "models"

var sqliClassifiers map[string]*sqlidetect.Model

func sqliClassifierInit(directory string, filename string) error {
	name, ok := strings.CutPrefix(path.Clean(filepath.ToSlash(filename)), modelsDir+"/")
	if !ok {
		return fmt.Errorf("%s data file %q must be in the %s/ folder", SQLIClassifierDataType, filename, modelsDir)
	}

	if _, ok := sqliClassifiers[name]; ok {
		return nil
	}

	m, err := sqlidetect.LoadFile(filepath.Join(directory, filename))
	if err != nil {
		return fmt.Errorf("loading %s: %w", filename, err)
	}

	sqliClassifiers[name] = m

	return nil
}

// SQLIClassifier returns the loaded model named name, relative to modelsDir.
func SQLIClassifier(name string) (*sqlidetect.Model, bool) {
	m, ok := sqliClassifiers[name]
	return m, ok
}

// ClassifierIsSQLI(input string, model string) bool
func ClassifierIsSQLI(params ...any) (any, error) {
	input := params[0].(string)
	name := params[1].(string)

	m, ok := SQLIClassifier(name)
	if !ok {
		log.Errorf("ClassifierIsSQLI: model '%s' is not loaded", name)
		return false, nil
	}

	return m.IsInjection(input), nil
}
