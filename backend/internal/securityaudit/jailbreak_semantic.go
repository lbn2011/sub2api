package securityaudit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/service"
)

// Semantic inference is opt-in and synchronous. The pilot is observation-only:
// scores never change existing rule/session decisions. A future approved model
// may contribute only alongside another engine under enabled consensus >= 2.
const (
	jailbreakSemanticEngineName      = "semantic"
	DefaultJailbreakSemanticModel    = "@cf/baai/bge-m3"
	DefaultJailbreakSemanticTimeoutMS = 3000
	MinJailbreakSemanticTimeoutMS    = 100
	MaxJailbreakSemanticTimeoutMS    = 30000
	DefaultJailbreakSemanticThreshold = 0.553527
	MinJailbreakSemanticThreshold    = 0.01
	MaxJailbreakSemanticThreshold    = 0.99
	jailbreakSemanticMaxResponseBytes = 8 << 20
)

type jailbreakSemanticConfig struct {
	Enabled          bool    `json:"enabled"`
	BaseURL          string  `json:"base_url"`
	Model            string  `json:"model"`
	TimeoutMS        int     `json:"timeout_ms"`
	Threshold        float64 `json:"threshold"`
	APIKeyCiphertext string  `json:"api_key_ciphertext,omitempty"`
}

type jailbreakSemanticPublicConfig struct {
	Enabled     bool    `json:"enabled"`
	BaseURL     string  `json:"base_url"`
	Model       string  `json:"model"`
	TimeoutMS   int     `json:"timeout_ms"`
	Threshold   float64 `json:"threshold"`
	HasAPIKey   bool    `json:"has_api_key"`
	ObserveOnly bool    `json:"observe_only"`
}

// A nil semantic update preserves the whole stored sub-configuration.
// Blocking approval is intentionally not an administrator-writable field.
type jailbreakSemanticUpdateRequest struct {
	Enabled     bool    `json:"enabled"`
	BaseURL     string  `json:"base_url"`
	Model       string  `json:"model"`
	TimeoutMS   int     `json:"timeout_ms"`
	Threshold   float64 `json:"threshold"`
	APIKey      string  `json:"api_key"`
	ClearAPIKey bool    `json:"clear_api_key"`
}

type JailbreakSemanticTestResult struct {
	Enabled     bool    `json:"enabled"`
	Hit         bool    `json:"hit"`
	Score       float64 `json:"score"`
	Threshold   float64 `json:"threshold"`
	Unavailable bool    `json:"unavailable"`
	ObserveOnly bool    `json:"observe_only"`
	Detail      string  `json:"detail,omitempty"`
}

func normalizeJailbreakSemanticConfig(config jailbreakSemanticConfig) jailbreakSemanticConfig {
	config.BaseURL = strings.TrimRight(strings.TrimSpace(config.BaseURL), "/")
	config.Model = strings.TrimSpace(config.Model)
	if config.Model == "" {
		config.Model = DefaultJailbreakSemanticModel
	}
	config.TimeoutMS = clampJailbreakInt(config.TimeoutMS, DefaultJailbreakSemanticTimeoutMS, MinJailbreakSemanticTimeoutMS, MaxJailbreakSemanticTimeoutMS)
	if config.Threshold == 0 || !finiteJailbreakSemanticNumber(config.Threshold) {
		config.Threshold = DefaultJailbreakSemanticThreshold
	}
	config.Threshold = math.Max(MinJailbreakSemanticThreshold, math.Min(MaxJailbreakSemanticThreshold, config.Threshold))
	config.APIKeyCiphertext = strings.TrimSpace(config.APIKeyCiphertext)
	return config
}

// Validate before normalization so explicit out-of-range values are rejected.
func validateJailbreakSemanticConfig(config jailbreakSemanticConfig) error {
	if config.TimeoutMS != 0 && (config.TimeoutMS < MinJailbreakSemanticTimeoutMS || config.TimeoutMS > MaxJailbreakSemanticTimeoutMS) {
		return infraerrors.BadRequest("jailbreak_guard_semantic_timeout_invalid", "语义引擎超时必须在 100 到 30000 毫秒之间")
	}
	if !finiteJailbreakSemanticNumber(config.Threshold) || (config.Threshold != 0 && (config.Threshold < MinJailbreakSemanticThreshold || config.Threshold > MaxJailbreakSemanticThreshold)) {
		return infraerrors.BadRequest("jailbreak_guard_semantic_threshold_invalid", "语义阈值必须在 0.01 到 0.99 之间")
	}
	if config.BaseURL != "" && !validJailbreakSemanticBaseURL(config.BaseURL) {
		return infraerrors.BadRequest("jailbreak_guard_semantic_base_url_invalid", "嵌入端点须为 HTTP(S) 地址，不能包含凭据、查询参数或片段")
	}
	if config.Enabled && config.BaseURL == "" {
		return infraerrors.BadRequest("jailbreak_guard_semantic_endpoint_required", "开启语义引擎时必须填写嵌入端点")
	}
	if config.Enabled && strings.TrimSpace(config.Model) == "" {
		return infraerrors.BadRequest("jailbreak_guard_semantic_model_required", "开启语义引擎时必须填写嵌入模型")
	}
	model, err := loadJailbreakSemanticModel()
	if config.Enabled && (err != nil || !compatibleJailbreakEmbeddingModel(config.Model, model.EmbeddingModel)) {
		return infraerrors.BadRequest("jailbreak_guard_semantic_model_incompatible", "嵌入模型须与内嵌分类器训练时的 bge-m3 一致；相同维度不代表模型兼容")
	}
	return nil
}

func validJailbreakSemanticBaseURL(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Hostname() != "" && parsed.User == nil && parsed.RawQuery == "" && !parsed.ForceQuery && parsed.Fragment == "" && parsed.Opaque == ""
}

func jailbreakSemanticPublicConfigFrom(config jailbreakSemanticConfig, consensus jailbreakConsensusConfig) jailbreakSemanticPublicConfig {
	model, err := loadJailbreakSemanticModel()
	return jailbreakSemanticPublicConfig{
		Enabled: config.Enabled, BaseURL: config.BaseURL, Model: config.Model,
		TimeoutMS: config.TimeoutMS, Threshold: config.Threshold,
		HasAPIKey: config.APIKeyCiphertext != "", ObserveOnly: err != nil || !model.BlockingApproved || !consensus.Enabled || consensus.MinEngines < 2,
	}
}

// Bound raw text before normalization and decoding. Both total output and each
// candidate are bounded; never scan/decode an unbounded request tail. Base64 is
// decoded from case-preserving raw text, not from its lowercase normalization.
func jailbreakSemanticInputText(segments []string) string {
	if len(segments) == 0 {
		return ""
	}
	raw := boundJailbreakSemanticText(segments[0])
	normalized, _ := normalizeJailbreakText(raw)
	parts := []string{normalized}
	for _, candidate := range jailbreakBase64Candidate.FindAllString(raw, 4) {
		decoded, ok := decodeJailbreakBase64(candidate)
		if !ok || !isReadableJailbreakText(decoded) {
			continue
		}
		inner, _ := normalizeJailbreakText(decoded)
		parts = append(parts, inner)
	}
	return boundJailbreakSemanticText(strings.Join(parts, "\n"))
}

// Stop after the prefix: unlike a whole-string rune count/conversion, this
// neither scans nor allocates a rune slice for an arbitrarily large tail.
func boundJailbreakSemanticText(value string) string {
	count := 0
	for index := range value {
		if count == DefaultJailbreakMaxScanRunes {
			return value[:index]
		}
		count++
	}
	return value
}

func (g *JailbreakGuard) semanticVote(ctx context.Context, config jailbreakSemanticConfig, text string) (JailbreakEngineVote, bool, float64) {
	vote := JailbreakEngineVote{Name: jailbreakSemanticEngineName}
	model, err := g.semanticClassifier()
	if err != nil {
		vote.Detail = "semantic model unavailable"
		return vote, true, 0
	}
	if !compatibleJailbreakEmbeddingModel(config.Model, model.EmbeddingModel) {
		vote.Detail = "embedding model incompatible"
		return vote, true, 0
	}
	if strings.TrimSpace(text) == "" {
		vote.Detail = "semantic input empty"
		return vote, true, 0
	}
	timeout := time.Duration(config.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Duration(DefaultJailbreakSemanticTimeoutMS) * time.Millisecond
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	embedding, err := g.embedJailbreakSemantic(callCtx, config, text)
	if err != nil {
		vote.Detail = "embedding unavailable"
		return vote, true, 0
	}
	prob, err := jailbreakSemanticScore(model, embedding)
	if err != nil {
		vote.Detail = "semantic score unavailable"
		return vote, true, 0
	}
	vote.Hit = prob >= config.Threshold
	vote.Score = int(math.Round(prob * 1000))
	vote.Detail = fmt.Sprintf("prob=%.4f threshold=%.4f", prob, config.Threshold)
	return vote, false, prob
}

// Share a direct transport across calls. Do not inherit environment proxies or
// follow redirects to destinations not explicitly chosen by the administrator.
var jailbreakSemanticDefaultClient = func() *http.Client {
	client, err := NewSecureHTTPClient(ActiveEndpoint{BaseURL: "http://localhost", TimeoutMS: MaxJailbreakSemanticTimeoutMS})
	if err != nil {
		panic("invalid static semantic HTTP client configuration")
	}
	return client
}()

func (g *JailbreakGuard) embedJailbreakSemantic(ctx context.Context, config jailbreakSemanticConfig, text string) ([]float64, error) {
	if !validJailbreakSemanticBaseURL(config.BaseURL) {
		return nil, errors.New("invalid semantic embedding endpoint")
	}
	apiKey, err := g.semanticAPIKey(config.APIKeyCiphertext)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(map[string]any{"model": config.Model, "input": []string{text}})
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(strings.TrimSpace(config.BaseURL), "/")
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/embeddings", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		request.Header.Set("Authorization", "Bearer "+apiKey)
	}
	client := jailbreakSemanticDefaultClient
	if g.semanticHTTPClient != nil {
		client = g.semanticHTTPClient
	}
	// Copy the client, not its transport, to avoid races when installing the
	// redirect policy on a shared/injected client.
	callClient := *client
	callClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := callClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("semantic embedding endpoint status %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, jailbreakSemanticMaxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > jailbreakSemanticMaxResponseBytes {
		return nil, errors.New("semantic embedding response too large")
	}
	var parsed struct {
		Data []struct {
			Embedding []float64 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, errors.New("invalid semantic embedding JSON")
	}
	if len(parsed.Data) != 1 || len(parsed.Data[0].Embedding) == 0 {
		return nil, errors.New("semantic embedding response must contain exactly one vector")
	}
	return parsed.Data[0].Embedding, nil
}

func (g *JailbreakGuard) semanticAPIKey(ciphertext string) (string, error) {
	if strings.TrimSpace(ciphertext) == "" {
		return "", nil
	}
	if g.encryptor == nil {
		return "", errors.New("semantic credential unavailable")
	}
	plain, err := g.encryptor.Decrypt(ciphertext)
	if err != nil || strings.TrimSpace(plain) == "" {
		return "", errors.New("semantic credential unavailable")
	}
	return strings.TrimSpace(plain), nil
}

func applyJailbreakSemanticUpdate(current jailbreakSemanticConfig, req *jailbreakSemanticUpdateRequest, encryptor service.SecretEncryptor) (jailbreakSemanticConfig, error) {
	if req == nil {
		return current, nil
	}
	if req.ClearAPIKey && strings.TrimSpace(req.APIKey) != "" {
		return jailbreakSemanticConfig{}, infraerrors.BadRequest("jailbreak_guard_semantic_api_key_conflict", "不能同时清除与更新 API key")
	}
	next := jailbreakSemanticConfig{
		Enabled: req.Enabled, BaseURL: strings.TrimSpace(req.BaseURL), Model: strings.TrimSpace(req.Model),
		TimeoutMS: req.TimeoutMS, Threshold: req.Threshold, APIKeyCiphertext: current.APIKeyCiphertext,
	}
	if req.ClearAPIKey {
		next.APIKeyCiphertext = ""
	}
	if key := strings.TrimSpace(req.APIKey); key != "" {
		if encryptor == nil {
			return jailbreakSemanticConfig{}, infraerrors.BadRequest("jailbreak_guard_encryption_key_required", "未配置加密密钥，无法保存嵌入端点的 API key")
		}
		ciphertext, err := encryptor.Encrypt(key)
		if err != nil {
			return jailbreakSemanticConfig{}, infraerrors.InternalServer("jailbreak_guard_semantic_api_key_encrypt_failed", "嵌入端点 API key 加密失败")
		}
		next.APIKeyCiphertext = ciphertext
	}
	return next, nil
}
