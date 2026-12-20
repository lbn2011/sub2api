import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import JailbreakGuardView from '../JailbreakGuardView.vue'
import type { JailbreakGuardConfig, JailbreakGuardRuntime, JailbreakRuleCatalog, JailbreakSemanticConfig } from '../types'

const mocks = vi.hoisted(() => ({
  getConfig: vi.fn(), updateConfig: vi.fn(), listRules: vi.fn(), testText: vi.fn(), getRuntime: vi.fn(), listGroups: vi.fn(),
}))

vi.mock('../api', () => ({ default: mocks }))
vi.mock('vue-i18n', async () => {
  const actual = await vi.importActual<typeof import('vue-i18n')>('vue-i18n')
  return {
    ...actual,
    useI18n: () => ({
      locale: { value: 'en' },
      t: (key: string, params?: Record<string, unknown>) => {
        const message = key.endsWith('.runtimeCountValues')
          ? '{scored} / {hits} / {unavailable}'
          : key.endsWith('.semanticScore')
            ? 'Score {score} / threshold {threshold}'
            : key
        return message.replace(/\{(\w+)\}/g, (_, token) => String(params?.[token] ?? `{${token}}`))
      },
    }),
  }
})

const semantic = (overrides: Partial<JailbreakSemanticConfig> = {}): JailbreakSemanticConfig => ({
  enabled: false,
  base_url: 'https://semantic.example/api',
  model: '@cf/baai/bge-m3',
  timeout_ms: 3000,
  threshold: 0.553527,
  has_api_key: true,
  observe_only: true,
  ...overrides,
})

const baseConfig = (overrides: Partial<JailbreakGuardConfig> = {}): JailbreakGuardConfig => ({
  enabled: true,
  mode: 'observe',
  effective_mode: 'observe',
  threshold: 60,
  all_groups: true,
  group_ids: [],
  disabled_rule_ids: [],
  config_version: 7,
  updated_at: '2026-07-16T00:00:00Z',
  updated_by: 1,
  change_summary: '{}',
  obfuscation: { enabled: false, homoglyph: false, leetspeak: false, encodings: [], cross_message: false, cross_message_turns: 3 },
  session: { enabled: false, window_seconds: 900, cumulative_threshold: 120, block_ttl_seconds: 3600, max_score_per_turn: 200 },
  output: { enabled: false, compliance_markers: false, system_prompt_echo: false, canary: false, max_scan_runes: 8000 },
  consensus: { enabled: false, min_engines: 2, fail_closed: false },
  semantic: semantic(),
  ...overrides,
})

const runtime = (overrides: Partial<JailbreakGuardRuntime> = {}): JailbreakGuardRuntime => ({
  effective_mode: 'observe', risk_control_enabled: true, config_version: 7, rule_count: 2, active_rule_count: 2,
  evaluated_total: 0, flagged_total: 0, blocked_total: 0, obfuscation_enabled: false, session_enabled: false,
  output_enabled: false, output_scanned_total: 0, output_blocked_total: 0, consensus_enabled: false,
  consensus_fail_closed: false, canary_enabled: false,
  semantic_enabled: true, semantic_model: '@cf/baai/bge-m3', semantic_model_version: 'pilot-v1', semantic_threshold: 0.553527,
  semantic_scored_total: 0, semantic_hit_total: 0, semantic_unavailable_total: 0, semantic_last_score: 0, semantic_observe_only: true,
  ...overrides,
})

const rules = (): JailbreakRuleCatalog => ({ rules: [], threshold: 60 })
const AppLayoutStub = { template: '<div><slot /></div>' }

function mountView() {
  return mount(JailbreakGuardView, { global: { stubs: { AppLayout: AppLayoutStub } } })
}

describe('JailbreakGuardView semantic engine', () => {
  beforeEach(() => {
    Object.values(mocks).forEach((mock) => mock.mockReset())
    mocks.getConfig.mockResolvedValue(baseConfig())
    mocks.getRuntime.mockResolvedValue(runtime())
    mocks.listRules.mockResolvedValue(rules())
    mocks.listGroups.mockResolvedValue([])
    mocks.updateConfig.mockImplementation(async () => baseConfig({ config_version: 8 }))
  })

  it('fills missing semantic config from defaults for a legacy server', async () => {
    mocks.getConfig.mockResolvedValue({ ...baseConfig(), semantic: undefined })
    const wrapper = mountView()
    await flushPromises()

    expect((wrapper.get('[data-test="semantic-model"]').element as HTMLInputElement).value).toBe('@cf/baai/bge-m3')
    expect((wrapper.get('[data-test="semantic-timeout"]').element as HTMLInputElement).value).toBe('3000')
    expect((wrapper.get('[data-test="semantic-threshold"]').element as HTMLInputElement).value).toBe('0.553527')
    expect(wrapper.get('[data-test="semantic-form"]').text()).not.toContain('validationHint')
  })

  it('submits semantic fields without observe_only and never prefills or renders a saved key', async () => {
    const temporaryKey = ['temporary', 'key', 'for-test'].join('-')
    mocks.updateConfig.mockResolvedValue(baseConfig({ config_version: 8, semantic: semantic({ has_api_key: false }) }))
    const wrapper = mountView()
    await flushPromises()

    const keyInput = wrapper.get('[data-test="semantic-api-key"]')
    expect((keyInput.element as HTMLInputElement).value).toBe('')
    expect(wrapper.text()).not.toContain('saved-key-value')

    await wrapper.get('[data-test="semantic-enabled"]').setValue(true)
    await wrapper.get('[data-test="semantic-base-url"]').setValue('https://semantic.example/v2')
    await wrapper.get('[data-test="semantic-model"]').setValue('bge-m3:latest')
    await wrapper.get('[data-test="semantic-timeout"]').setValue('4500')
    await wrapper.get('[data-test="semantic-threshold"]').setValue('0.61')
    await keyInput.setValue(temporaryKey)
    await wrapper.get('[data-test="save-jailbreak-config"]').trigger('click')
    await flushPromises()

    const payload = mocks.updateConfig.mock.calls[0][0]
    expect(payload.expected_config_version).toBe(7)
    expect(payload.semantic).toEqual({
      enabled: true,
      base_url: 'https://semantic.example/v2',
      model: 'bge-m3:latest',
      timeout_ms: 4500,
      threshold: 0.61,
      api_key: temporaryKey,
    })
    expect(payload.semantic).not.toHaveProperty('observe_only')
    expect((wrapper.get('[data-test="semantic-api-key"]').element as HTMLInputElement).value).toBe('')
    expect(wrapper.text()).toContain('admin.jailbreakGuard.semantic.keyMissing')
    expect(wrapper.text()).not.toContain(temporaryKey)
  })

  it('sends only the clear marker when clearing a saved key', async () => {
    const wrapper = mountView()
    await flushPromises()

    await wrapper.get('[data-test="semantic-clear-key"]').setValue(true)
    await wrapper.get('[data-test="save-jailbreak-config"]').trigger('click')
    await flushPromises()

    expect(mocks.updateConfig.mock.calls[0][0].semantic).toEqual({
      enabled: false,
      base_url: 'https://semantic.example/api',
      model: '@cf/baai/bge-m3',
      timeout_ms: 3000,
      threshold: 0.553527,
      clear_api_key: true,
    })
    expect((wrapper.get('[data-test="semantic-api-key"]').element as HTMLInputElement).value).toBe('')
    expect((wrapper.get('[data-test="semantic-clear-key"]').element as HTMLInputElement).checked).toBe(false)
  })

  it('makes a new key and clear marker mutually exclusive', async () => {
    const temporaryKey = ['replacement', 'key', 'for-test'].join('-')
    const wrapper = mountView()
    await flushPromises()

    await wrapper.get('[data-test="semantic-clear-key"]').setValue(true)
    await wrapper.get('[data-test="semantic-api-key"]').setValue(temporaryKey)
    expect((wrapper.get('[data-test="semantic-clear-key"]').element as HTMLInputElement).checked).toBe(false)
    await wrapper.get('[data-test="save-jailbreak-config"]').trigger('click')
    await flushPromises()

    expect(mocks.updateConfig.mock.calls[0][0].semantic).toHaveProperty('api_key', temporaryKey)
    expect(mocks.updateConfig.mock.calls[0][0].semantic).not.toHaveProperty('clear_api_key')
  })

  it('retains a temporary key after a failed save and clears it on reset', async () => {
    const temporaryKey = ['temporary', 'key', 'for-test'].join('-')
    mocks.updateConfig.mockRejectedValue(new Error('version conflict'))
    const wrapper = mountView()
    await flushPromises()
    const keyInput = wrapper.get('[data-test="semantic-api-key"]')

    await keyInput.setValue(temporaryKey)
    await wrapper.get('[data-test="save-jailbreak-config"]').trigger('click')
    await flushPromises()
    expect((wrapper.get('[data-test="semantic-api-key"]').element as HTMLInputElement).value).toBe(temporaryKey)
    expect(wrapper.get('[role="alert"]').text()).toContain('version conflict')

    await wrapper.get('button.btn-secondary').trigger('click')
    expect((wrapper.get('[data-test="semantic-api-key"]').element as HTMLInputElement).value).toBe('')
    expect((wrapper.get('[data-test="semantic-clear-key"]').element as HTMLInputElement).checked).toBe(false)
  })

  it('shows a backend consensus-unreachable error without lowering the configured minimum', async () => {
    mocks.updateConfig.mockRejectedValue(new Error('consensus unreachable'))
    const wrapper = mountView()
    await flushPromises()

    await wrapper.get('[data-test="tier-consensus-enabled"]').setValue(true)
    await wrapper.get('[data-test="consensus-min-engines"]').setValue('4')
    await wrapper.get('[data-test="save-jailbreak-config"]').trigger('click')
    await flushPromises()

    expect(mocks.updateConfig.mock.calls[0][0].consensus.min_engines).toBe(4)
    expect((wrapper.get('[data-test="consensus-min-engines"]').element as HTMLInputElement).value).toBe('4')
    expect(wrapper.get('[role="alert"]').text()).toContain('consensus unreachable')
  })

  it('blocks invalid endpoint URLs, unsupported models, and out-of-range numeric values', async () => {
    const wrapper = mountView()
    await flushPromises()
    const save = wrapper.get('[data-test="save-jailbreak-config"]')

    await wrapper.get('[data-test="semantic-enabled"]').setValue(true)
    await wrapper.get('[data-test="semantic-base-url"]').setValue('https://user@example.test/api?x=1#part')
    expect((save.element as HTMLButtonElement).disabled).toBe(true)

    await wrapper.get('[data-test="semantic-base-url"]').setValue('https://semantic.example/api')
    await wrapper.get('[data-test="semantic-model"]').setValue('embedding-v2')
    expect((save.element as HTMLButtonElement).disabled).toBe(true)

    await wrapper.get('[data-test="semantic-model"]').setValue('bge-m3:latest')
    await wrapper.get('[data-test="semantic-timeout"]').setValue('30001')
    expect((save.element as HTMLButtonElement).disabled).toBe(true)

    await wrapper.get('[data-test="semantic-timeout"]').setValue('30000')
    await wrapper.get('[data-test="semantic-threshold"]').setValue('1')
    expect((save.element as HTMLButtonElement).disabled).toBe(true)

    await wrapper.get('[data-test="semantic-threshold"]').setValue('0.99')
    expect((save.element as HTMLButtonElement).disabled).toBe(false)

    await wrapper.get('[data-test="tier-consensus-enabled"]').setValue(true)
    await wrapper.get('[data-test="consensus-min-engines"]').setValue('5')
    expect((save.element as HTMLButtonElement).disabled).toBe(true)
    expect(wrapper.text()).toContain('minEnginesInvalid')
    await wrapper.get('[data-test="consensus-min-engines"]').setValue('4')
    expect((save.element as HTMLButtonElement).disabled).toBe(false)
  })

  it('shows semantic runtime zero scores and separates unavailable from hits in test results', async () => {
    mocks.testText
      .mockResolvedValueOnce({
        kind: 'allow', action: 'allow', mode: 'observe', score: 0, threshold: 60, scan_runes: 0, matches: [], latency_ms: 3,
        semantic: { enabled: true, hit: false, score: 0, threshold: 0.553527, unavailable: true, observe_only: true },
      })
      .mockResolvedValueOnce({
        kind: 'allow', action: 'allow', mode: 'observe', score: 0, threshold: 60, scan_runes: 0, matches: [], latency_ms: 3,
        semantic: { enabled: true, hit: true, score: 0.8, threshold: 0.553527, unavailable: false, observe_only: true },
      })
    const wrapper = mountView()
    await flushPromises()

    const runtimePanel = wrapper.get('[data-test="semantic-runtime"]').text()
    expect(runtimePanel).toContain('0 / 0 / 0')
    expect(runtimePanel).toContain('0')
    expect(runtimePanel).not.toContain('noScore')
    await wrapper.get('textarea').setValue('harmless synthetic input')
    await wrapper.get('[data-test="run-jailbreak-test"]').trigger('click')
    await flushPromises()

    const result = wrapper.get('[data-test="semantic-test-result"]').text()
    expect(result).toContain('semanticUnavailable')
    expect(result).not.toContain('semanticHit')
    expect(result).toContain('Score 0 / threshold 0.553527')
    expect(result).not.toContain('harmless synthetic input')
    expect(wrapper.text()).toContain('admin.jailbreakGuard.test.action: allow')

    await wrapper.get('[data-test="run-jailbreak-test"]').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-test="semantic-test-result"]').text()).toContain('semanticHit')
    expect(wrapper.get('[data-test="semantic-test-result"]').text()).not.toContain('semanticUnavailable')
  })
})
