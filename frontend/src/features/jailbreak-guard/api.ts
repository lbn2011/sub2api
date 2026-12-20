import { apiClient } from '@/api/client'
import {
  DEFAULT_JAILBREAK_SEMANTIC_CONFIG,
  type JailbreakGuardConfig,
  type JailbreakGuardGroup,
  type JailbreakGuardRuntime,
  type JailbreakGuardUpdateRequest,
  type JailbreakRuleCatalog,
  type JailbreakTestResult,
} from './types'

const basePath = '/admin/jailbreak-guard'

export function normalizeConfig(data: JailbreakGuardConfig): JailbreakGuardConfig {
  return { ...data, semantic: { ...DEFAULT_JAILBREAK_SEMANTIC_CONFIG, ...data.semantic } }
}

export async function getConfig(): Promise<JailbreakGuardConfig> {
  const { data } = await apiClient.get<JailbreakGuardConfig>(`${basePath}/config`)
  return normalizeConfig(data)
}

export async function updateConfig(payload: JailbreakGuardUpdateRequest): Promise<JailbreakGuardConfig> {
  const { data } = await apiClient.put<JailbreakGuardConfig>(`${basePath}/config`, payload)
  return normalizeConfig(data)
}

export async function listRules(): Promise<JailbreakRuleCatalog> {
  const { data } = await apiClient.get<JailbreakRuleCatalog>(`${basePath}/rules`)
  return data
}

export async function testText(text: string): Promise<JailbreakTestResult> {
  const { data } = await apiClient.post<JailbreakTestResult>(`${basePath}/test`, { text })
  return data
}

export async function getRuntime(): Promise<JailbreakGuardRuntime> {
  const { data } = await apiClient.get<JailbreakGuardRuntime>(`${basePath}/runtime`)
  return data
}

export async function listGroups(): Promise<JailbreakGuardGroup[]> {
  const { data } = await apiClient.get<JailbreakGuardGroup[]>('/admin/groups/all', {
    params: { include_inactive: true },
  })
  return data
}

export const jailbreakGuardAPI = {
  getConfig,
  updateConfig,
  listRules,
  testText,
  getRuntime,
  listGroups,
}

export default jailbreakGuardAPI
