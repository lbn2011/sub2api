package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/securityaudit"
	"github.com/gin-gonic/gin"
)

const securityAuditOutputRequestContextKey = "sub2api.security_audit.output_request"

// securityAuditOutputRequestForContext 取出本次请求在输入侧审查时构建的请求快照。
//
// 输出侧检测需要分组、协议与请求体（用于系统提示词回显比对），这些信息在
// 输入侧审查时已经解析过，直接复用可以避免重复读请求体。
func securityAuditOutputRequestForContext(c *gin.Context) (securityaudit.Request, bool) {
	if c == nil {
		return securityaudit.Request{}, false
	}
	value, exists := c.Get(securityAuditOutputRequestContextKey)
	if !exists {
		return securityaudit.Request{}, false
	}
	request, ok := value.(securityaudit.Request)
	return request, ok
}

// SecurityAuditOutputMiddleware 在网关响应链路上执行第三档输出侧检测。
//
// 接入方式：在 apiKeyAuth 之后、路由处理器之前注册。它包装 ResponseWriter：
//   - 非流式响应先缓冲，等处理器结束后统一判定；命中阻断模式则替换为错误响应。
//   - 流式响应（SSE）边转发边抽取模型文本，命中后补写一个 error 事件并停止转发。
//
// 未启用第三档时直接放行，不产生任何额外开销。
func (h *GatewayHandler) SecurityAuditOutputMiddleware() gin.HandlerFunc {
	if h == nil {
		return func(c *gin.Context) { c.Next() }
	}
	return securityAuditOutputMiddleware(h.securityAuditCoordinator)
}

// SecurityAuditOutputMiddleware 是 OpenAI 网关处理器的同名入口。
func (h *OpenAIGatewayHandler) SecurityAuditOutputMiddleware() gin.HandlerFunc {
	if h == nil {
		return func(c *gin.Context) { c.Next() }
	}
	return securityAuditOutputMiddleware(h.securityAuditCoordinator)
}

func securityAuditOutputMiddleware(coordinator *securityaudit.Coordinator) gin.HandlerFunc {
	return func(c *gin.Context) {
		if coordinator == nil || !coordinator.OutputEnabled() {
			c.Next()
			return
		}
		writer := &securityAuditOutputWriter{
			ResponseWriter: c.Writer,
			context:        c,
			coordinator:    coordinator,
		}
		c.Writer = writer
		c.Next()
		writer.finalize()
	}
}

// securityAuditOutputWriter 包装 gin.ResponseWriter，负责缓冲或增量扫描响应。
type securityAuditOutputWriter struct {
	gin.ResponseWriter
	context     *gin.Context
	coordinator *securityaudit.Coordinator

	streaming   bool
	decided     bool
	status      int
	blocked     bool
	passthrough bool

	buffer       bytes.Buffer
	bufferLimit  int
	streamText   strings.Builder
	streamBuffer string
}

const securityAuditOutputBufferLimit = 4 << 20 // 4 MiB：超过后转为透传，不再扫描

func (w *securityAuditOutputWriter) WriteHeader(code int) {
	if w.decided {
		return
	}
	w.decide()
	if w.streaming || w.passthrough {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	w.status = code
}

func (w *securityAuditOutputWriter) WriteHeaderNow() {
	if w.decided {
		return
	}
	w.decide()
	if w.streaming || w.passthrough {
		w.ResponseWriter.WriteHeaderNow()
		return
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
}

func (w *securityAuditOutputWriter) Write(data []byte) (int, error) {
	if !w.decided {
		w.decide()
	}
	if w.blocked {
		// 已被判定阻断，后续数据直接丢弃（客户端看到的是错误事件/错误响应）。
		return len(data), nil
	}
	if w.streaming {
		return w.writeStreaming(data)
	}
	if w.passthrough {
		return w.ResponseWriter.Write(data)
	}
	if w.buffer.Len()+len(data) > w.bufferLimit {
		// 超过缓冲上限：先写出已缓冲内容并转为透传，避免无限占用内存。
		w.passthrough = true
		if w.status != 0 {
			w.ResponseWriter.WriteHeader(w.status)
		}
		if w.buffer.Len() > 0 {
			_, _ = w.ResponseWriter.Write(w.buffer.Bytes())
			w.buffer.Reset()
		}
		return w.ResponseWriter.Write(data)
	}
	w.buffer.Write(data)
	return len(data), nil
}

func (w *securityAuditOutputWriter) WriteString(data string) (int, error) {
	return w.Write([]byte(data))
}

func (w *securityAuditOutputWriter) Flush() {
	if w.streaming || w.passthrough {
		w.ResponseWriter.Flush()
	}
}

func (w *securityAuditOutputWriter) Status() int {
	if !w.streaming && !w.passthrough && w.status != 0 {
		return w.status
	}
	return w.ResponseWriter.Status()
}

func (w *securityAuditOutputWriter) Written() bool {
	if w.passthrough || w.streaming {
		return w.ResponseWriter.Written()
	}
	return w.status != 0 || w.buffer.Len() > 0
}

func (w *securityAuditOutputWriter) Size() int {
	if w.passthrough || w.streaming {
		return w.ResponseWriter.Size()
	}
	if w.buffer.Len() > 0 {
		return w.buffer.Len()
	}
	return w.ResponseWriter.Size()
}

// decide 在首次写出时判断本次是 SSE 流式还是普通响应。
func (w *securityAuditOutputWriter) decide() {
	if w.decided {
		return
	}
	w.decided = true
	contentType := strings.ToLower(w.ResponseWriter.Header().Get("Content-Type"))
	w.streaming = strings.Contains(contentType, "text/event-stream")
	w.bufferLimit = securityAuditOutputBufferLimit
}

// writeStreaming 在 SSE 流式响应中增量扫描模型文本。
func (w *securityAuditOutputWriter) writeStreaming(data []byte) (int, error) {
	if w.blocked {
		return len(data), nil
	}
	w.streamBuffer += string(data)
	for {
		index := strings.Index(w.streamBuffer, "\n\n")
		if index < 0 {
			break
		}
		event := w.streamBuffer[:index+2]
		w.streamBuffer = w.streamBuffer[index+2:]
		if w.scanStreamEvent([]byte(event)) {
			return len(data), nil
		}
	}
	return w.ResponseWriter.Write(data)
}

// scanStreamEvent 扫描一个完整 SSE 事件；返回 true 表示已经命中阻断并补写了错误事件。
func (w *securityAuditOutputWriter) scanStreamEvent(event []byte) bool {
	for _, payload := range securityaudit.ExtractJailbreakSSEDataLines(event) {
		text := securityaudit.ExtractJailbreakStreamText([]byte(payload))
		if text == "" {
			continue
		}
		w.streamText.WriteString(text)
		request, ok := securityAuditOutputRequestForContext(w.context)
		if !ok {
			continue
		}
		verdict := w.coordinator.EvaluateOutput(w.context.Request.Context(), request, w.streamText.String())
		if verdict != nil && verdict.Kind == securityaudit.DecisionBlock {
			w.blocked = true
			w.writeStreamBlocked(verdict)
			return true
		}
	}
	return false
}

// writeStreamBlocked 在 SSE 流中补写 error 事件。
func (w *securityAuditOutputWriter) writeStreamBlocked(verdict *securityaudit.JailbreakVerdict) {
	payload, err := json.Marshal(gin.H{"error": gin.H{
		"type":    "permission_error",
		"code":    securityaudit.ErrorCodeJailbreakOutputBlocked,
		"message": securityaudit.JailbreakGuardOutputBlockMessage,
	}})
	if err != nil {
		payload = []byte(`{"error":{"type":"permission_error","code":"jailbreak_guard_output_blocked"}}`)
	}
	event := fmt.Sprintf("event: error\ndata: %s\n\n", payload)
	_, _ = w.ResponseWriter.Write([]byte(event))
	w.ResponseWriter.Flush()
	_ = verdict
}

// finalize 在处理器结束后执行非流式响应的判定与写出。
func (w *securityAuditOutputWriter) finalize() {
	if w.context != nil && w.context.Writer != w {
		// 处理器替换了 writer（少见），不再干预。
		return
	}
	if w.streaming || w.passthrough || w.blocked {
		return
	}
	request, ok := securityAuditOutputRequestForContext(w.context)
	if !ok {
		w.flushBuffered()
		return
	}
	text := securityaudit.ExtractJailbreakResponseText(w.buffer.Bytes())
	if text != "" {
		if verdict := w.coordinator.EvaluateOutput(w.context.Request.Context(), request, text); verdict != nil && verdict.Kind == securityaudit.DecisionBlock {
			w.blocked = true
			w.writeBlockedResponse(request, verdict)
			return
		}
	}
	w.flushBuffered()
}

func (w *securityAuditOutputWriter) flushBuffered() {
	status := w.status
	if status == 0 {
		status = http.StatusOK
	}
	w.ResponseWriter.WriteHeader(status)
	if w.buffer.Len() > 0 {
		_, _ = w.ResponseWriter.Write(w.buffer.Bytes())
	}
}

func (w *securityAuditOutputWriter) writeBlockedResponse(request securityaudit.Request, verdict *securityaudit.JailbreakVerdict) {
	header := w.ResponseWriter.Header()
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Del("Content-Length")

	switch request.Protocol {
	case "anthropic_messages":
		w.ResponseWriter.WriteHeader(http.StatusForbidden)
		_, _ = w.ResponseWriter.Write([]byte(`{"type":"error","error":{"type":"permission_error","code":"` +
			securityaudit.ErrorCodeJailbreakOutputBlocked + `","message":"` +
			securityaudit.JailbreakGuardOutputBlockMessage + `"}}`))
	case "gemini":
		w.ResponseWriter.WriteHeader(http.StatusForbidden)
		_, _ = w.ResponseWriter.Write([]byte(`{"error":{"code":403,"message":"` +
			securityaudit.JailbreakGuardOutputBlockMessage + `","status":"PERMISSION_DENIED"}}`))
	default:
		w.ResponseWriter.WriteHeader(http.StatusForbidden)
		_, _ = w.ResponseWriter.Write([]byte(`{"error":{"type":"permission_error","code":"` +
			securityaudit.ErrorCodeJailbreakOutputBlocked + `","message":"` +
			securityaudit.JailbreakGuardOutputBlockMessage + `"}}`))
	}
	_ = verdict
}
