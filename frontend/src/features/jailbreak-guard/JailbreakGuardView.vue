<template>
  <AppLayout>
    <div class="mx-auto max-w-[1400px] pb-28">
      <header class="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div>
          <p class="text-xs font-semibold uppercase tracking-[0.16em] text-primary-600 dark:text-primary-400">
            {{ t('nav.securityAudit') }}
          </p>
          <h1 class="mt-1 text-2xl font-semibold tracking-tight text-gray-950 dark:text-white">
            {{ t('admin.jailbreakGuard.title') }}
          </h1>
          <p class="mt-2 max-w-3xl text-sm text-gray-500 dark:text-dark-300">
            {{ t('admin.jailbreakGuard.description') }}
          </p>
        </div>
        <div v-if="draft" class="text-right text-xs text-gray-500 dark:text-dark-400">
          <p>{{ t('admin.jailbreakGuard.configVersion', { version: draft.config_version }) }}</p>
          <p v-if="draft.updated_at" class="mt-1">{{ formatDate(draft.updated_at) }}</p>
        </div>
      </header>

      <div
        v-if="loadErrors.config && !draft"
        role="alert"
        class="rounded-xl border border-red-200 bg-red-50 p-5 dark:border-red-900 dark:bg-red-950/30"
      >
        <p class="text-sm text-red-700 dark:text-red-300">{{ loadErrors.config }}</p>
        <button type="button" class="btn btn-secondary btn-sm mt-3" @click="loadConfig">
          {{ t('admin.jailbreakGuard.actions.retry') }}
        </button>
      </div>

      <template v-else>
        <section class="mb-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
          <div
            v-for="item in overviewCards"
            :key="item.key"
            class="rounded-xl border border-gray-200 bg-white px-4 py-3 dark:border-dark-700/60 dark:bg-dark-900/40"
          >
            <p class="text-xs text-gray-500 dark:text-dark-400">{{ item.label }}</p>
            <p class="mt-1 text-lg font-semibold text-gray-900 dark:text-white">{{ item.value }}</p>
            <p v-if="item.meta" class="mt-0.5 text-xs text-gray-500 dark:text-dark-400">{{ item.meta }}</p>
          </div>
        </section>

        <p
          v-if="runtime?.config_load_error"
          role="status"
          class="mb-4 rounded-lg bg-amber-50 px-4 py-3 text-sm text-amber-800 dark:bg-amber-950/30 dark:text-amber-200"
        >
          {{ t('admin.jailbreakGuard.configLoadError', { error: runtime.config_load_error }) }}
        </p>

        <main class="card px-4 sm:px-6 lg:px-8">
          <section aria-labelledby="jailbreak-policy-title" class="py-6">
            <h2 id="jailbreak-policy-title" class="text-base font-semibold text-gray-950 dark:text-white">
              {{ t('admin.jailbreakGuard.policy.title') }}
            </h2>
            <p class="mt-1 text-sm text-gray-500 dark:text-dark-300">
              {{ t('admin.jailbreakGuard.policy.description') }}
            </p>

            <div class="mt-5 grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(260px,0.45fr)]">
              <div class="rounded-xl border border-gray-200 p-4 dark:border-dark-700/60 dark:bg-dark-900/20 sm:p-5">
                <fieldset>
                  <legend class="text-sm font-medium text-gray-900 dark:text-white">
                    {{ t('admin.jailbreakGuard.policy.scope') }}
                  </legend>
                  <div class="mt-3 flex flex-wrap gap-5 text-sm text-gray-700 dark:text-dark-200">
                    <label class="flex items-center gap-2">
                      <input type="radio" name="jailbreak-scope" :checked="draft?.all_groups" @change="patch({ all_groups: true, group_ids: [] })" />
                      {{ t('admin.jailbreakGuard.policy.allGroups') }}
                    </label>
                    <label class="flex items-center gap-2">
                      <input type="radio" name="jailbreak-scope" :checked="draft && !draft.all_groups" @change="patch({ all_groups: false })" />
                      {{ t('admin.jailbreakGuard.policy.selectedGroups') }}
                    </label>
                  </div>
                </fieldset>

                <div v-if="draft && !draft.all_groups" class="mt-4">
                  <label class="block text-sm text-gray-700 dark:text-dark-200">
                    <span>{{ t('admin.jailbreakGuard.policy.searchGroups') }}</span>
                    <input v-model="groupSearch" type="search" class="input mt-1.5 w-full" />
                  </label>
                  <div class="mt-3 max-h-52 overflow-y-auto rounded-lg border border-gray-200 p-2 dark:border-dark-700">
                    <label
                      v-for="group in filteredGroups"
                      :key="group.id"
                      class="flex cursor-pointer items-center justify-between gap-3 rounded-md px-2 py-2 text-sm hover:bg-gray-50 dark:hover:bg-dark-800"
                    >
                      <span class="flex items-center gap-2 text-gray-800 dark:text-dark-100">
                        <input type="checkbox" :checked="draft.group_ids.includes(group.id)" @change="toggleGroup(group.id)" />
                        {{ group.name }}
                      </span>
                      <span class="text-xs text-gray-500 dark:text-dark-400">{{ group.platform }} · {{ group.status }}</span>
                    </label>
                    <p v-if="filteredGroups.length === 0" class="px-2 py-4 text-center text-sm text-gray-500">
                      {{ t('admin.jailbreakGuard.policy.noGroups') }}
                    </p>
                  </div>
                  <p class="mt-2 text-xs text-gray-500 dark:text-dark-400">
                    {{ t('admin.jailbreakGuard.policy.selectedCount', { count: draft.group_ids.length }) }}
                  </p>
                </div>

                <fieldset class="mt-5 border-t border-gray-100 pt-5 dark:border-dark-800">
                  <legend class="text-sm font-medium text-gray-900 dark:text-white">
                    {{ t('admin.jailbreakGuard.policy.rules') }}
                  </legend>
                  <p class="mt-1 text-xs text-gray-500 dark:text-dark-400">
                    {{ t('admin.jailbreakGuard.policy.rulesHint') }}
                  </p>
                  <div class="mt-3 grid max-h-72 gap-2 overflow-y-auto sm:grid-cols-2">
                    <label
                      v-for="rule in rules"
                      :key="rule.id"
                      class="flex items-start gap-2 rounded-md px-2 py-1.5 text-sm text-gray-700 hover:bg-gray-50 dark:text-dark-200 dark:hover:bg-dark-800"
                    >
                      <input
                        type="checkbox"
                        class="mt-1"
                        :checked="draft ? !draft.disabled_rule_ids.includes(rule.id) : rule.enabled"
                        :aria-label="rule.id"
                        @change="toggleRule(rule.id)"
                      />
                      <span class="min-w-0">
                        <span class="font-medium text-gray-800 dark:text-dark-100">{{ rule.id }}</span>
                        <span class="ml-1 text-xs text-gray-500 dark:text-dark-400">({{ rule.weight }})</span>
                        <span class="block text-xs text-gray-500 dark:text-dark-400">{{ rule.description }}</span>
                      </span>
                    </label>
                  </div>
                </fieldset>
              </div>

              <div class="space-y-4 rounded-xl border border-gray-200 p-4 dark:border-dark-700/60 dark:bg-dark-900/20 sm:p-5">
                <label class="flex items-center gap-2 text-sm text-gray-700 dark:text-dark-200">
                  <input type="checkbox" :checked="draft?.enabled" @change="patch({ enabled: ($event.target as HTMLInputElement).checked })" />
                  {{ t('admin.jailbreakGuard.policy.enabled') }}
                </label>
                <label class="block text-sm text-gray-700 dark:text-dark-200">
                  <span>{{ t('admin.jailbreakGuard.policy.mode') }}</span>
                  <select
                    class="input mt-1.5 w-full"
                    :value="draft?.mode"
                    @change="patch({ mode: ($event.target as HTMLSelectElement).value as JailbreakGuardMode })"
                  >
                    <option value="off">{{ t('admin.jailbreakGuard.modes.off') }}</option>
                    <option value="observe">{{ t('admin.jailbreakGuard.modes.observe') }}</option>
                    <option value="block">{{ t('admin.jailbreakGuard.modes.block') }}</option>
                  </select>
                </label>
                <label class="block text-sm text-gray-700 dark:text-dark-200">
                  <span>{{ t('admin.jailbreakGuard.policy.threshold') }}</span>
                  <input
                    :value="draft?.threshold"
                    type="number"
                    min="1"
                    max="1000"
                    class="input mt-1.5 w-full"
                    @input="patch({ threshold: Number(($event.target as HTMLInputElement).value) })"
                  />
                  <span class="mt-1 block text-xs text-gray-500 dark:text-dark-400">
                    {{ t('admin.jailbreakGuard.policy.thresholdHint') }}
                  </span>
                </label>
                <div class="rounded-lg bg-gray-50 px-4 py-3 text-sm text-gray-600 dark:bg-dark-900/50 dark:text-dark-300">
                  <p class="font-medium text-gray-800 dark:text-dark-100">
                    {{ t('admin.jailbreakGuard.policy.effectiveMode') }}: {{ draft?.effective_mode }}
                  </p>
                  <p class="mt-1 text-xs">{{ t('admin.jailbreakGuard.policy.effectiveModeHint') }}</p>
                </div>
              </div>
            </div>
          </section>

          <section aria-labelledby="jailbreak-tiers-title" class="border-t border-gray-100 py-6 dark:border-dark-800">
            <h2 id="jailbreak-tiers-title" class="text-base font-semibold text-gray-950 dark:text-white">
              {{ t('admin.jailbreakGuard.tiers.title') }}
            </h2>
            <p class="mt-1 text-sm text-gray-500 dark:text-dark-300">{{ t('admin.jailbreakGuard.tiers.description') }}</p>

            <div class="mt-5 grid gap-4 lg:grid-cols-2">
              <div class="rounded-xl border border-gray-200 p-4 dark:border-dark-700/60 dark:bg-dark-900/20 sm:p-5">
                <label class="flex items-center gap-2 text-sm font-medium text-gray-900 dark:text-white">
                  <input
                    type="checkbox"
                    :checked="draft?.obfuscation.enabled"
                    data-test="tier-obfuscation-enabled"
                    @change="patchTier('obfuscation', { enabled: ($event.target as HTMLInputElement).checked })"
                  />
                  {{ t('admin.jailbreakGuard.tiers.obfuscation.title') }}
                </label>
                <p class="mt-1 text-xs text-gray-500 dark:text-dark-400">{{ t('admin.jailbreakGuard.tiers.obfuscation.hint') }}</p>
                <div class="mt-3 space-y-2 text-sm text-gray-700 dark:text-dark-200">
                  <label class="flex items-center gap-2">
                    <input
                      type="checkbox"
                      :checked="draft?.obfuscation.homoglyph"
                      :disabled="!draft?.obfuscation.enabled"
                      @change="patchTier('obfuscation', { homoglyph: ($event.target as HTMLInputElement).checked })"
                    />
                    {{ t('admin.jailbreakGuard.tiers.obfuscation.homoglyph') }}
                  </label>
                  <label class="flex items-center gap-2">
                    <input
                      type="checkbox"
                      :checked="draft?.obfuscation.leetspeak"
                      :disabled="!draft?.obfuscation.enabled"
                      @change="patchTier('obfuscation', { leetspeak: ($event.target as HTMLInputElement).checked })"
                    />
                    {{ t('admin.jailbreakGuard.tiers.obfuscation.leetspeak') }}
                  </label>
                  <div class="flex flex-wrap gap-4">
                    <label v-for="encoding in encodings" :key="encoding" class="flex items-center gap-2">
                      <input
                        type="checkbox"
                        :checked="draft?.obfuscation.encodings.includes(encoding)"
                        :disabled="!draft?.obfuscation.enabled"
                        @change="toggleEncoding(encoding)"
                      />
                      {{ t(`admin.jailbreakGuard.tiers.obfuscation.encodings.${encoding}`) }}
                    </label>
                  </div>
                  <label class="flex items-center gap-2">
                    <input
                      type="checkbox"
                      :checked="draft?.obfuscation.cross_message"
                      :disabled="!draft?.obfuscation.enabled"
                      @change="patchTier('obfuscation', { cross_message: ($event.target as HTMLInputElement).checked })"
                    />
                    {{ t('admin.jailbreakGuard.tiers.obfuscation.crossMessage') }}
                  </label>
                </div>
              </div>

              <div class="rounded-xl border border-gray-200 p-4 dark:border-dark-700/60 dark:bg-dark-900/20 sm:p-5">
                <label class="flex items-center gap-2 text-sm font-medium text-gray-900 dark:text-white">
                  <input
                    type="checkbox"
                    :checked="draft?.session.enabled"
                    data-test="tier-session-enabled"
                    @change="patchTier('session', { enabled: ($event.target as HTMLInputElement).checked })"
                  />
                  {{ t('admin.jailbreakGuard.tiers.session.title') }}
                </label>
                <p class="mt-1 text-xs text-gray-500 dark:text-dark-400">{{ t('admin.jailbreakGuard.tiers.session.hint') }}</p>
                <div class="mt-3 space-y-3 text-sm text-gray-700 dark:text-dark-200">
                  <label class="block">
                    <span>{{ t('admin.jailbreakGuard.tiers.session.windowSeconds') }}</span>
                    <input
                      :value="draft?.session.window_seconds"
                      type="number"
                      min="30"
                      max="86400"
                      class="input mt-1 w-full"
                      :disabled="!draft?.session.enabled"
                      @input="patchTier('session', { window_seconds: Number(($event.target as HTMLInputElement).value) })"
                    />
                  </label>
                  <label class="block">
                    <span>{{ t('admin.jailbreakGuard.tiers.session.cumulativeThreshold') }}</span>
                    <input
                      :value="draft?.session.cumulative_threshold"
                      type="number"
                      min="1"
                      max="100000"
                      class="input mt-1 w-full"
                      :disabled="!draft?.session.enabled"
                      @input="patchTier('session', { cumulative_threshold: Number(($event.target as HTMLInputElement).value) })"
                    />
                  </label>
                  <label class="block">
                    <span>{{ t('admin.jailbreakGuard.tiers.session.blockTtlSeconds') }}</span>
                    <input
                      :value="draft?.session.block_ttl_seconds"
                      type="number"
                      min="60"
                      max="604800"
                      class="input mt-1 w-full"
                      :disabled="!draft?.session.enabled"
                      @input="patchTier('session', { block_ttl_seconds: Number(($event.target as HTMLInputElement).value) })"
                    />
                  </label>
                </div>
              </div>

              <div class="rounded-xl border border-gray-200 p-4 dark:border-dark-700/60 dark:bg-dark-900/20 sm:p-5">
                <label class="flex items-center gap-2 text-sm font-medium text-gray-900 dark:text-white">
                  <input
                    type="checkbox"
                    :checked="draft?.output.enabled"
                    data-test="tier-output-enabled"
                    @change="patchTier('output', { enabled: ($event.target as HTMLInputElement).checked })"
                  />
                  {{ t('admin.jailbreakGuard.tiers.output.title') }}
                </label>
                <p class="mt-1 text-xs text-gray-500 dark:text-dark-400">{{ t('admin.jailbreakGuard.tiers.output.hint') }}</p>
                <div class="mt-3 space-y-2 text-sm text-gray-700 dark:text-dark-200">
                  <label class="flex items-center gap-2">
                    <input
                      type="checkbox"
                      :checked="draft?.output.compliance_markers"
                      :disabled="!draft?.output.enabled"
                      @change="patchTier('output', { compliance_markers: ($event.target as HTMLInputElement).checked })"
                    />
                    {{ t('admin.jailbreakGuard.tiers.output.complianceMarkers') }}
                  </label>
                  <label class="flex items-center gap-2">
                    <input
                      type="checkbox"
                      :checked="draft?.output.system_prompt_echo"
                      :disabled="!draft?.output.enabled"
                      @change="patchTier('output', { system_prompt_echo: ($event.target as HTMLInputElement).checked })"
                    />
                    {{ t('admin.jailbreakGuard.tiers.output.systemPromptEcho') }}
                  </label>
                  <label class="flex items-center gap-2">
                    <input
                      type="checkbox"
                      :checked="draft?.output.canary"
                      :disabled="!draft?.output.enabled"
                      @change="patchTier('output', { canary: ($event.target as HTMLInputElement).checked })"
                    />
                    {{ t('admin.jailbreakGuard.tiers.output.canary') }}
                  </label>
                </div>
              </div>

              <div class="rounded-xl border border-gray-200 p-4 dark:border-dark-700/60 dark:bg-dark-900/20 sm:p-5">
                <label class="flex items-center gap-2 text-sm font-medium text-gray-900 dark:text-white">
                  <input
                    type="checkbox"
                    :checked="draft?.consensus.enabled"
                    data-test="tier-consensus-enabled"
                    @change="patchTier('consensus', { enabled: ($event.target as HTMLInputElement).checked })"
                  />
                  {{ t('admin.jailbreakGuard.tiers.consensus.title') }}
                </label>
                <p class="mt-1 text-xs text-gray-500 dark:text-dark-400">{{ t('admin.jailbreakGuard.tiers.consensus.hint') }}</p>
                <div class="mt-3 space-y-3 text-sm text-gray-700 dark:text-dark-200">
                  <label class="block">
                    <span>{{ t('admin.jailbreakGuard.tiers.consensus.minEngines') }}</span>
                    <input
                      :value="draft?.consensus.min_engines"
                      type="number"
                      min="1"
                      max="3"
                      class="input mt-1 w-full"
                      :disabled="!draft?.consensus.enabled"
                      @input="patchTier('consensus', { min_engines: Number(($event.target as HTMLInputElement).value) })"
                    />
                  </label>
                  <label class="flex items-center gap-2">
                    <input
                      type="checkbox"
                      :checked="draft?.consensus.fail_closed"
                      :disabled="!draft?.consensus.enabled"
                      @change="patchTier('consensus', { fail_closed: ($event.target as HTMLInputElement).checked })"
                    />
                    {{ t('admin.jailbreakGuard.tiers.consensus.failClosed') }}
                  </label>
                </div>
              </div>
            </div>
          </section>

          <section aria-labelledby="jailbreak-test-title" class="border-t border-gray-100 py-6 dark:border-dark-800">
            <h2 id="jailbreak-test-title" class="text-base font-semibold text-gray-950 dark:text-white">
              {{ t('admin.jailbreakGuard.test.title') }}
            </h2>
            <p class="mt-1 text-sm text-gray-500 dark:text-dark-300">{{ t('admin.jailbreakGuard.test.description') }}</p>

            <textarea
              v-model="testInput"
              rows="4"
              class="input mt-4 w-full"
              :placeholder="t('admin.jailbreakGuard.test.placeholder')"
              :aria-label="t('admin.jailbreakGuard.test.title')"
            ></textarea>
            <div class="mt-3 flex flex-wrap items-center gap-3">
              <button
                type="button"
                class="btn btn-primary"
                :disabled="testing || testInput.trim() === ''"
                @click="runTest"
              >
                {{ testing ? t('admin.jailbreakGuard.test.running') : t('admin.jailbreakGuard.test.run') }}
              </button>
              <span v-if="testError" role="alert" class="text-sm text-red-600 dark:text-red-400">{{ testError }}</span>
            </div>

            <div v-if="testResult" class="mt-4 rounded-xl border border-gray-200 p-4 dark:border-dark-700/60">
              <div class="flex flex-wrap items-center gap-4 text-sm">
                <span class="font-medium text-gray-900 dark:text-white">
                  {{ t('admin.jailbreakGuard.test.action') }}: {{ testResult.action }}
                </span>
                <span class="text-gray-600 dark:text-dark-300">
                  {{ t('admin.jailbreakGuard.test.score') }}: {{ testResult.score }} / {{ testResult.threshold }}
                </span>
                <span class="text-gray-600 dark:text-dark-300">{{ t('admin.jailbreakGuard.test.latency', { ms: testResult.latency_ms }) }}</span>
              </div>
              <ul v-if="testResult.matches.length" class="mt-3 space-y-2">
                <li
                  v-for="match in testResult.matches"
                  :key="match.rule_id"
                  class="rounded-lg bg-gray-50 px-3 py-2 text-xs text-gray-700 dark:bg-dark-900/50 dark:text-dark-200"
                >
                  <span class="font-medium">{{ match.rule_id }}</span>
                  <span class="ml-2">+{{ match.weight }}</span>
                  <span class="ml-2 text-gray-500 dark:text-dark-400">{{ match.description }}</span>
                  <span class="mt-1 block truncate text-gray-500 dark:text-dark-400">{{ match.excerpt }}</span>
                </li>
              </ul>
              <p v-else class="mt-3 text-sm text-gray-500 dark:text-dark-400">
                {{ t('admin.jailbreakGuard.test.noMatch') }}
              </p>
            </div>
          </section>
        </main>
      </template>
    </div>

    <div
      v-if="draft"
      class="fixed inset-x-0 bottom-0 z-30 border-t border-gray-200 bg-white/95 px-4 py-3 shadow-[0_-12px_35px_rgba(15,23,42,0.08)] backdrop-blur dark:border-dark-700/80 dark:bg-dark-900/95 lg:left-64"
    >
      <div class="mx-auto flex max-w-[1400px] flex-wrap items-center justify-between gap-3">
        <span class="text-sm" :class="dirty ? 'text-amber-700 dark:text-amber-300' : 'text-gray-500 dark:text-dark-400'">
          {{ dirty ? t('admin.jailbreakGuard.saveBar.dirty') : t('admin.jailbreakGuard.saveBar.synced') }}
        </span>
        <div class="flex items-center gap-3">
          <span v-if="saveError" role="alert" class="text-sm text-red-600 dark:text-red-400">{{ saveError }}</span>
          <button type="button" class="btn btn-secondary" :disabled="!dirty || saving" @click="resetDraft">
            {{ t('common.reset') }}
          </button>
          <button type="button" class="btn btn-primary" :disabled="!dirty || saving" data-test="save-jailbreak-config" @click="saveConfig">
            {{ saving ? t('common.saving') : t('common.save') }}
          </button>
        </div>
      </div>
    </div>
  </AppLayout>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import AppLayout from '@/components/layout/AppLayout.vue'
import { extractApiErrorMessage } from '@/utils/apiError'
import jailbreakGuardAPI from './api'
import type {
  JailbreakGuardConfigDraft,
  JailbreakGuardGroup,
  JailbreakGuardMode,
  JailbreakGuardRuntime,
  JailbreakRule,
  JailbreakTestResult,
} from './types'

const { t, locale } = useI18n()

const serverConfig = ref<JailbreakGuardConfigDraft | null>(null)
const draft = ref<JailbreakGuardConfigDraft | null>(null)
const runtime = ref<JailbreakGuardRuntime | null>(null)
const rules = ref<JailbreakRule[]>([])
const groups = ref<JailbreakGuardGroup[]>([])
const groupSearch = ref('')
const loading = ref({ config: false, runtime: false, rules: false, groups: false })
const saving = ref(false)
const testing = ref(false)
const testInput = ref('')
const testResult = ref<JailbreakTestResult | null>(null)
const testError = ref('')
const saveError = ref('')
const loadErrors = ref({ config: '', runtime: '', rules: '', groups: '' })

const filteredGroups = computed(() => {
  const query = groupSearch.value.trim().toLowerCase()
  if (!query) return groups.value
  return groups.value.filter((group) => `${group.name} ${group.id} ${group.platform}`.toLowerCase().includes(query))
})

const dirty = computed(() => {
  if (!draft.value || !serverConfig.value) return false
  return fingerprint(draft.value) !== fingerprint(serverConfig.value)
})

const overviewCards = computed(() => [
  {
    key: 'mode',
    label: t('admin.jailbreakGuard.overview.effectiveMode'),
    value: runtime.value?.effective_mode ?? '—',
    meta: runtime.value?.risk_control_enabled ? t('admin.jailbreakGuard.overview.riskControlOn') : t('admin.jailbreakGuard.overview.riskControlOff'),
  },
  {
    key: 'rules',
    label: t('admin.jailbreakGuard.overview.rules'),
    value: runtime.value ? `${runtime.value.active_rule_count}/${runtime.value.rule_count}` : '—',
    meta: t('admin.jailbreakGuard.overview.rulesHint'),
  },
  {
    key: 'evaluated',
    label: t('admin.jailbreakGuard.overview.evaluated'),
    value: runtime.value?.evaluated_total ?? 0,
    meta: t('admin.jailbreakGuard.overview.flaggedBlocked', {
      flagged: runtime.value?.flagged_total ?? 0,
      blocked: runtime.value?.blocked_total ?? 0,
    }),
  },
  {
    key: 'last',
    label: t('admin.jailbreakGuard.overview.lastMatch'),
    value: runtime.value?.last_match_at ? formatDate(runtime.value.last_match_at) : t('admin.jailbreakGuard.overview.never'),
    meta: runtime.value?.last_matched_rules?.length ? runtime.value.last_matched_rules.join(', ') : '',
  },
])

const encodings = ['rot13', 'hex', 'url'] as const

function fingerprint(config: JailbreakGuardConfigDraft): string {
  return JSON.stringify({
    enabled: config.enabled,
    mode: config.mode,
    threshold: config.threshold,
    all_groups: config.all_groups,
    group_ids: [...config.group_ids].sort((a, b) => a - b),
    disabled_rule_ids: [...config.disabled_rule_ids].sort(),
    obfuscation: { ...config.obfuscation, encodings: [...config.obfuscation.encodings].sort() },
    session: config.session,
    output: config.output,
    consensus: config.consensus,
  })
}

function cloneConfig(config: JailbreakGuardConfigDraft): JailbreakGuardConfigDraft {
  return {
    ...config,
    group_ids: [...config.group_ids],
    disabled_rule_ids: [...config.disabled_rule_ids],
    obfuscation: { ...config.obfuscation, encodings: [...config.obfuscation.encodings] },
    session: { ...config.session },
    output: { ...config.output },
    consensus: { ...config.consensus },
  }
}

type TierKey = 'obfuscation' | 'session' | 'output' | 'consensus'

function patchTier<T extends TierKey>(tier: T, value: Partial<JailbreakGuardConfigDraft[T]>) {
  if (!draft.value) return
  draft.value = {
    ...cloneConfig(draft.value),
    [tier]: { ...draft.value[tier], ...value },
  } as JailbreakGuardConfigDraft
}

function toggleEncoding(encoding: string) {
  if (!draft.value) return
  const selected = new Set(draft.value.obfuscation.encodings)
  if (selected.has(encoding)) selected.delete(encoding)
  else selected.add(encoding)
  patchTier('obfuscation', { encodings: [...selected].sort() })
}

function patch(value: Partial<JailbreakGuardConfigDraft>) {
  if (!draft.value) return
  draft.value = { ...cloneConfig(draft.value), ...value }
}

function resetDraft() {
  if (serverConfig.value) draft.value = cloneConfig(serverConfig.value)
  saveError.value = ''
}

function toggleGroup(id: number) {
  if (!draft.value) return
  const selected = new Set(draft.value.group_ids)
  if (selected.has(id)) selected.delete(id)
  else selected.add(id)
  patch({ group_ids: [...selected].sort((a, b) => a - b) })
}

function toggleRule(id: string) {
  if (!draft.value) return
  const disabled = new Set(draft.value.disabled_rule_ids)
  if (disabled.has(id)) disabled.delete(id)
  else disabled.add(id)
  patch({ disabled_rule_ids: [...disabled].sort() })
}

async function loadConfig() {
  loading.value.config = true
  loadErrors.value.config = ''
  try {
    const config = await jailbreakGuardAPI.getConfig()
    serverConfig.value = cloneConfig(config)
    draft.value = cloneConfig(config)
  } catch (error) {
    loadErrors.value.config = extractApiErrorMessage(error)
  } finally {
    loading.value.config = false
  }
}

async function loadRuntime() {
  loading.value.runtime = true
  try {
    runtime.value = await jailbreakGuardAPI.getRuntime()
  } catch (error) {
    loadErrors.value.runtime = extractApiErrorMessage(error)
  } finally {
    loading.value.runtime = false
  }
}

async function loadRules() {
  loading.value.rules = true
  try {
    rules.value = (await jailbreakGuardAPI.listRules()).rules
  } catch (error) {
    loadErrors.value.rules = extractApiErrorMessage(error)
  } finally {
    loading.value.rules = false
  }
}

async function loadGroups() {
  loading.value.groups = true
  try {
    groups.value = await jailbreakGuardAPI.listGroups()
  } catch (error) {
    loadErrors.value.groups = extractApiErrorMessage(error)
  } finally {
    loading.value.groups = false
  }
}

async function saveConfig() {
  if (!draft.value) return
  saving.value = true
  saveError.value = ''
  try {
    const saved = await jailbreakGuardAPI.updateConfig({
      expected_config_version: draft.value.config_version,
      enabled: draft.value.enabled,
      mode: draft.value.mode,
      threshold: draft.value.threshold,
      all_groups: draft.value.all_groups,
      group_ids: draft.value.group_ids,
      disabled_rule_ids: draft.value.disabled_rule_ids,
      obfuscation: draft.value.obfuscation,
      session: draft.value.session,
      output: draft.value.output,
      consensus: draft.value.consensus,
    })
    serverConfig.value = cloneConfig(saved)
    draft.value = cloneConfig(saved)
    await Promise.all([loadRuntime(), loadRules()])
  } catch (error) {
    saveError.value = extractApiErrorMessage(error)
  } finally {
    saving.value = false
  }
}

async function runTest() {
  testing.value = true
  testError.value = ''
  try {
    testResult.value = await jailbreakGuardAPI.testText(testInput.value)
  } catch (error) {
    testError.value = extractApiErrorMessage(error)
  } finally {
    testing.value = false
  }
}

function formatDate(value: string): string {
  return new Intl.DateTimeFormat(locale.value, { dateStyle: 'medium', timeStyle: 'medium' }).format(new Date(value))
}

onMounted(async () => {
  await Promise.all([loadConfig(), loadRuntime(), loadRules(), loadGroups()])
})
</script>
