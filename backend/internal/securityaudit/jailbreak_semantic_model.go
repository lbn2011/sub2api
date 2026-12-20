package securityaudit

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"sync"
)

// The embedded pilot is for observation only. Blocking approval is release
// metadata, not an administrator setting. Missing approval fails safely to
// observation; it must not be inferred from calibration metrics alone.
//
//go:embed jailbreak_semantic_model.json
var jailbreakSemanticModelJSON []byte

type jailbreakSemanticModel struct {
	Version          string    `json:"version"`
	Type             string    `json:"type"`
	EmbeddingModel   string    `json:"embedding_model"`
	Dim              int       `json:"dim"`
	Weights          []float64 `json:"weights"`
	Intercept        float64   `json:"intercept"`
	Threshold        float64   `json:"threshold"`
	FPRBudget        float64   `json:"fpr_budget"`
	BlockingApproved bool      `json:"blocking_approved"`
}

var (
	jailbreakSemanticModelOnce sync.Once
	jailbreakSemanticModelData *jailbreakSemanticModel
	jailbreakSemanticModelErr  error
)

func loadJailbreakSemanticModel() (*jailbreakSemanticModel, error) {
	jailbreakSemanticModelOnce.Do(func() {
		var model jailbreakSemanticModel
		if err := json.Unmarshal(jailbreakSemanticModelJSON, &model); err != nil {
			jailbreakSemanticModelErr = fmt.Errorf("parse embedded semantic model: %w", err)
			return
		}
		if err := validateJailbreakSemanticModel(&model); err != nil {
			jailbreakSemanticModelErr = err
			return
		}
		jailbreakSemanticModelData = &model
	})
	return jailbreakSemanticModelData, jailbreakSemanticModelErr
}

func validateJailbreakSemanticModel(model *jailbreakSemanticModel) error {
	if model == nil || model.Type != "logistic_regression" || model.Version == "" || model.EmbeddingModel == "" {
		return fmt.Errorf("invalid semantic model metadata")
	}
	if model.Dim <= 0 || len(model.Weights) != model.Dim {
		return fmt.Errorf("semantic model dimension mismatch")
	}
	if !finiteJailbreakSemanticNumber(model.Threshold) || model.Threshold <= 0 || model.Threshold >= 1 || !finiteJailbreakSemanticNumber(model.Intercept) {
		return fmt.Errorf("invalid semantic model parameters")
	}
	for _, weight := range model.Weights {
		if !finiteJailbreakSemanticNumber(weight) {
			return fmt.Errorf("invalid semantic model weight")
		}
	}
	return nil
}

// semanticClassifier is a narrow test seam: tests inject a tiny immutable
// fixture per guard, without modifying the process-wide embedded model.
func (g *JailbreakGuard) semanticClassifier() (*jailbreakSemanticModel, error) {
	if g != nil && g.semanticModel != nil {
		if err := validateJailbreakSemanticModel(g.semanticModel); err != nil {
			return nil, err
		}
		return g.semanticModel, nil
	}
	return loadJailbreakSemanticModel()
}

func (g *JailbreakGuard) semanticObserveOnly() bool {
	model, err := g.semanticClassifier()
	return err != nil || !model.BlockingApproved
}

func jailbreakSemanticModelVersion() string {
	model, err := loadJailbreakSemanticModel()
	if err != nil {
		return ""
	}
	return model.Version
}

func jailbreakSemanticModelDefaultThreshold() float64 {
	model, err := loadJailbreakSemanticModel()
	if err != nil {
		return DefaultJailbreakSemanticThreshold
	}
	return model.Threshold
}

func compatibleJailbreakEmbeddingModel(configured, trained string) bool {
	canonical := func(name string) string {
		name = strings.ToLower(strings.TrimSpace(name))
		switch name {
		case "@cf/baai/bge-m3", "baai/bge-m3", "bge-m3", "bge-m3:latest":
			return "bge-m3"
		default:
			return name
		}
	}
	return canonical(configured) == canonical(trained)
}

func finiteJailbreakSemanticNumber(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0)
}

// jailbreakSemanticScore matches the offline pipeline: L2 normalization then
// sigmoid(w*x+b). A different model's same-dimensional vectors are not
// interchangeable; the caller validates the configured model's identity.
func jailbreakSemanticScore(model *jailbreakSemanticModel, embedding []float64) (float64, error) {
	if err := validateJailbreakSemanticModel(model); err != nil {
		return 0, err
	}
	if len(embedding) != model.Dim {
		return 0, fmt.Errorf("embedding dimension mismatch: got %d want %d", len(embedding), model.Dim)
	}
	var norm float64
	for _, value := range embedding {
		if !finiteJailbreakSemanticNumber(value) {
			return 0, fmt.Errorf("non-finite embedding")
		}
		norm = math.Hypot(norm, value)
	}
	if norm == 0 || !finiteJailbreakSemanticNumber(norm) {
		return 0, fmt.Errorf("invalid embedding norm")
	}
	var dot float64
	for i, weight := range model.Weights {
		dot += weight * (embedding[i] / norm)
	}
	if !finiteJailbreakSemanticNumber(dot + model.Intercept) {
		return 0, fmt.Errorf("non-finite semantic score")
	}
	return sigmoid(dot + model.Intercept), nil
}

func sigmoid(x float64) float64 {
	if x >= 0 {
		z := math.Exp(-x)
		return 1 / (1 + z)
	}
	z := math.Exp(x)
	return z / (1 + z)
}
