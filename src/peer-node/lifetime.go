package main

import (
	"errors"
	"path/filepath"
	"strings"
)

const productionStateDir = `C:\ProgramData\TailRoute\pair-node`

func isProductionStateDir(dir string) bool {
	return filepath.IsAbs(dir) && strings.EqualFold(filepath.Clean(dir), productionStateDir)
}
func validateLifetime(dir string, seconds int) error {
	if seconds == 900 {
		return nil
	}
	if seconds == 0 && isProductionStateDir(dir) {
		return nil
	}
	return errors.New("workspace lifetime must be 900 seconds; zero requires protected production state")
}
