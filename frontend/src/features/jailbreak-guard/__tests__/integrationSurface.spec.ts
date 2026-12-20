import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import en from '@/i18n/locales/en'
import zh from '@/i18n/locales/zh'

const here = dirname(fileURLToPath(import.meta.url))
const read = (path: string) => readFileSync(resolve(here, path), 'utf8')

describe('Jailbreak Guard integration surface', () => {
  it('registers an admin and risk-control guarded route', () => {
    const router = read('../../../router/index.ts')
    expect(router).toContain("path: '/admin/jailbreak-guard'")
    const start = router.indexOf("path: '/admin/jailbreak-guard'")
    const route = router.slice(start, router.indexOf("path: '/admin/usage'", start))
    expect(route).toContain('requiresAuth: true')
    expect(route).toContain('requiresAdmin: true')
    expect(route).toContain('requiresRiskControl: true')
    expect(route).toContain("component: () => import('@/features/jailbreak-guard/JailbreakGuardView.vue')")
  })

  it('is listed in the security audit sidebar group', () => {
    const sidebar = read('../../../components/layout/AppSidebar.vue')
    const group = sidebar.slice(sidebar.indexOf("path: '/admin/security-audit'"), sidebar.indexOf("path: '/admin/redeem'"))
    expect(group).toContain("path: '/admin/jailbreak-guard'")
    expect(group).toContain("t('nav.jailbreakGuard')")
  })

  it('keeps the locale trees symmetric and names every operational control', () => {
    expect(Object.keys(zh.admin.jailbreakGuard)).toEqual(Object.keys(en.admin.jailbreakGuard))
    expect(Object.keys(zh.admin.jailbreakGuard.policy)).toEqual(Object.keys(en.admin.jailbreakGuard.policy))
    expect(Object.keys(zh.admin.jailbreakGuard.semantic)).toEqual(Object.keys(en.admin.jailbreakGuard.semantic))
    expect(Object.keys(zh.admin.jailbreakGuard.test)).toEqual(Object.keys(en.admin.jailbreakGuard.test))
    expect(zh.nav.jailbreakGuard).toBeTruthy()
    expect(en.nav.jailbreakGuard).toBeTruthy()

    const view = read('../JailbreakGuardView.vue')
    expect(view).toContain('aria-label')
    expect(view).toContain('aria-labelledby')
    expect(view).toContain('role="alert"')
    expect(view).toContain('data-test="save-jailbreak-config"')
  })
})
