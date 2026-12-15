package securityaudit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// 第二档加固：会话级累积风险。
//
// 单轮打分有个结构性盲点：渐进式越狱（crescendo）每一轮都「看起来正常」，
// 单独都不过阈值，但连起来构成攻击。这一层按 api_key + 用户维度维护一个滑动
// 窗口的累计分：单轮只累加不拦截，窗口内累计分越阈值才拦截，命中后把会话
// 拉黑一段时间。
//
// 存储优先用 Redis（多实例共享），不可用时降级为进程内 map（单实例语义）。
// 降级是显式的：Runtime() 会报告当前后端，管理员能看出多实例部署下是否失效。
type JailbreakSessionStore interface {
	// AddScore 把 delta 累加到会话窗口，返回窗口内累计分。
	AddScore(ctx context.Context, key string, delta int, window time.Duration) (int, error)
	// Blocked 报告会话是否处于拉黑期。
	Blocked(ctx context.Context, key string) (bool, error)
	// Block 把会话拉黑 ttl 时长。
	Block(ctx context.Context, key string, ttl time.Duration) error
	// Reset 清空会话的累计分（拉黑解除后重新计数）。
	Reset(ctx context.Context, key string) error
	// Backend 返回存储后端名称，用于运行态展示。
	Backend() string
}

const (
	jailbreakSessionScorePrefix = "sub2api:jailbreak:session:score:"
	jailbreakSessionBlockPrefix = "sub2api:jailbreak:session:block:"
)

// RedisJailbreakSessionStore 是多实例共享的会话风险存储。
type RedisJailbreakSessionStore struct {
	client *redis.Client
}

func NewRedisJailbreakSessionStore(client *redis.Client) *RedisJailbreakSessionStore {
	return &RedisJailbreakSessionStore{client: client}
}

func (s *RedisJailbreakSessionStore) Backend() string { return "redis" }

func (s *RedisJailbreakSessionStore) AddScore(ctx context.Context, key string, delta int, window time.Duration) (int, error) {
	if s == nil || s.client == nil {
		return 0, errJailbreakSessionUnavailable
	}
	if key == "" || delta <= 0 {
		return 0, nil
	}
	if window <= 0 {
		window = DefaultJailbreakSessionWindowSeconds * time.Second
	}
	redisKey := jailbreakSessionScorePrefix + key
	// INCRBY + EXPIRE 不是原子的，但这里只用于风险累计：最坏情况是窗口被
	// 重置一次，不会造成漏拦以外的安全问题；用 Pipeline 把往返压到一次。
	pipe := s.client.Pipeline()
	incr := pipe.IncrBy(ctx, redisKey, int64(delta))
	pipe.Expire(ctx, redisKey, window)
	if _, err := pipe.Exec(ctx); err != nil {
		return 0, err
	}
	return int(incr.Val()), nil
}

func (s *RedisJailbreakSessionStore) Blocked(ctx context.Context, key string) (bool, error) {
	if s == nil || s.client == nil {
		return false, errJailbreakSessionUnavailable
	}
	if key == "" {
		return false, nil
	}
	n, err := s.client.Exists(ctx, jailbreakSessionBlockPrefix+key).Result()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (s *RedisJailbreakSessionStore) Block(ctx context.Context, key string, ttl time.Duration) error {
	if s == nil || s.client == nil {
		return errJailbreakSessionUnavailable
	}
	if key == "" {
		return nil
	}
	if ttl <= 0 {
		ttl = DefaultJailbreakSessionBlockTTLSeconds * time.Second
	}
	return s.client.Set(ctx, jailbreakSessionBlockPrefix+key, "1", ttl).Err()
}

func (s *RedisJailbreakSessionStore) Reset(ctx context.Context, key string) error {
	if s == nil || s.client == nil {
		return errJailbreakSessionUnavailable
	}
	if key == "" {
		return nil
	}
	return s.client.Del(ctx, jailbreakSessionScorePrefix+key).Err()
}

// memoryJailbreakSessionStore 是 Redis 不可用时的进程内降级实现。
//
// 它只在单实例语义下正确；多实例部署时会话风险不会跨实例汇总，Runtime()
// 通过 Backend()=="memory" 明确暴露这一点。
type memoryJailbreakSessionStore struct {
	mu     sync.Mutex
	scores map[string]memorySessionScore
	blocks map[string]time.Time
	clock  Clock
}

type memorySessionScore struct {
	value    int
	expireAt time.Time
}

func newMemoryJailbreakSessionStore(clock Clock) *memoryJailbreakSessionStore {
	if clock == nil {
		clock = realClock{}
	}
	return &memoryJailbreakSessionStore{
		scores: make(map[string]memorySessionScore), blocks: make(map[string]time.Time), clock: clock,
	}
}

func (s *memoryJailbreakSessionStore) Backend() string { return "memory" }

func (s *memoryJailbreakSessionStore) AddScore(_ context.Context, key string, delta int, window time.Duration) (int, error) {
	if key == "" || delta <= 0 {
		return 0, nil
	}
	if window <= 0 {
		window = DefaultJailbreakSessionWindowSeconds * time.Second
	}
	now := s.clock.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.scores[key]
	if entry.expireAt.IsZero() || now.After(entry.expireAt) {
		entry = memorySessionScore{}
	}
	entry.value += delta
	entry.expireAt = now.Add(window)
	s.scores[key] = entry
	// 顺带回收过期条目，避免长时间运行后 map 无界增长。
	if len(s.scores) > 4096 {
		for k, v := range s.scores {
			if now.After(v.expireAt) {
				delete(s.scores, k)
			}
		}
	}
	return entry.value, nil
}

func (s *memoryJailbreakSessionStore) Blocked(_ context.Context, key string) (bool, error) {
	if key == "" {
		return false, nil
	}
	now := s.clock.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	expireAt, ok := s.blocks[key]
	if !ok {
		return false, nil
	}
	if now.After(expireAt) {
		delete(s.blocks, key)
		return false, nil
	}
	return true, nil
}

func (s *memoryJailbreakSessionStore) Block(_ context.Context, key string, ttl time.Duration) error {
	if key == "" {
		return nil
	}
	if ttl <= 0 {
		ttl = DefaultJailbreakSessionBlockTTLSeconds * time.Second
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blocks[key] = s.clock.Now().Add(ttl)
	if len(s.blocks) > 4096 {
		now := s.clock.Now()
		for k, v := range s.blocks {
			if now.After(v) {
				delete(s.blocks, k)
			}
		}
	}
	return nil
}

func (s *memoryJailbreakSessionStore) Reset(_ context.Context, key string) error {
	if key == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.scores, key)
	return nil
}

// jailbreakSessionKey 生成会话风险键。
//
// 网关 Request 里没有客户端 IP / User-Agent，因此键只能落在 api_key 与用户上。
// 取舍说明：同一把 key 下并发的多个会话会共享同一个风险窗口。因为窗口默认
// 只有 15 分钟、且累计阈值（默认 120）高于单轮 critical 规则权重（60），
// 正常用户不会因为并发会话被误拦；而攻击者反复试探会在窗口内累积，正是本档
// 想抓的行为。若后续 Request 增加会话指纹字段，只需改这一个函数。
func jailbreakSessionKey(req Request) string {
	parts := make([]string, 0, 3)
	if req.APIKeyID > 0 {
		parts = append(parts, "key="+strconv.FormatInt(req.APIKeyID, 10))
	}
	if req.UserID > 0 {
		parts = append(parts, "user="+strconv.FormatInt(req.UserID, 10))
	}
	if req.GroupID != nil && *req.GroupID > 0 {
		parts = append(parts, "group="+strconv.FormatInt(*req.GroupID, 10))
	}
	if len(parts) == 0 {
		return ""
	}
	sum := sha256.Sum256([]byte("jailbreak-session:v1|" + strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])
}

// errJailbreakSessionUnavailable 表示会话存储后端不可用。
var errJailbreakSessionUnavailable = &JailbreakSessionError{Code: "jailbreak_guard_session_unavailable"}

// JailbreakSessionError 是会话存储错误。
type JailbreakSessionError struct{ Code string }

func (e *JailbreakSessionError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return e.Code
}
