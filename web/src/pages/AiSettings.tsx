import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { api, type AiProviderSettings } from '../api'

const names: Record<string, string> = {
  openai: 'OpenAI (GPT)', anthropic: 'Anthropic (Claude)', gemini: 'Google Gemini',
  openrouter: 'OpenRouter', custom: 'Custom (OpenAI-compatible)', ollama: 'Ollama (self-hosted)',
}

export function AiSettings() {
  const cache = useQueryClient()
  const query = useQuery({ queryKey: ['aiProviderSettings'], queryFn: api.aiProviderSettings })
  const [draft, setDraft] = useState<AiProviderSettings | null>(null)
  const [key, setKey] = useState('')
  const [clearApiKey, setClearApiKey] = useState(false)
  const settings = draft ?? query.data
  const save = useMutation({
    mutationFn: api.saveAiProviderSettings,
    onSuccess: async () => {
      await cache.invalidateQueries({ queryKey: ['aiProviderSettings'] })
      setDraft(null)
      setKey('')
      setClearApiKey(false)
    },
  })
  const test = useMutation({ mutationFn: api.testAiProvider })

  return <div className="page"><h1>AI settings</h1>
    <p className="cap">Bring your own API key: AI explanations run on your provider account, so there is
      no AI markup and no surprise bill from us. Core protection — auto-block, monitors and alerts —
      works exactly the same with AI off. Your key is stored encrypted and is never shown again.</p>
    {query.isPending && <p role="status">Loading provider settings…</p>}
    {query.error && <p role="alert">{query.error.message}</p>}
    {settings && <form className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)', alignItems: 'stretch' }} onSubmit={event => {
      event.preventDefault()
      save.mutate({ enabled: settings.enabled, provider: settings.provider, model: settings.model,
        apiKey: key || null, clearApiKey,
        baseUrl: settings.provider === 'custom' ? settings.baseUrl : null })
    }}>
      <label style={{ flexBasis: '100%' }}><input type="checkbox" checked={settings.enabled}
        onChange={e => setDraft({ ...settings, enabled: e.target.checked })} /> Enable AI incident explanations</label>
      <label className="field">Provider<select value={settings.provider} onChange={event => {
        const provider = event.target.value
        setDraft({ ...settings, provider, model: settings.models[provider],
          hasKey: query.data?.provider === provider && query.data.hasKey })
        setKey('')
        setClearApiKey(false)
      }}>
        {Object.keys(settings.models).map(provider => <option key={provider} value={provider}>{names[provider] ?? provider}</option>)}
      </select></label>
      <label className="field">Model<input required maxLength={96} value={settings.model}
        onChange={event => setDraft({ ...settings, model: event.target.value })} /></label>
      {settings.provider === 'custom' && <label className="field wide">Base URL (HTTPS)<input required type="url"
        placeholder="https://llm.example.com/v1" value={settings.baseUrl ?? ''}
        onChange={event => setDraft({ ...settings, baseUrl: event.target.value })} /></label>}
      {settings.provider !== 'ollama' && <>
        {!settings.credentialStorageReady && <p role="alert">API key storage is not configured on the central server. Configure the shared AI encryption key on API and Worker before saving a hosted-provider key.</p>}
        <label className="field wide">{settings.hasKey ? 'Replace API key (stored key is never shown)' : 'API key'}<input type="password" autoComplete="new-password" value={key}
          maxLength={4096} disabled={clearApiKey} onChange={event => setKey(event.target.value)} /></label>
        {settings.hasKey && <label style={{ flexBasis: '100%' }}><input type="checkbox" checked={clearApiKey} onChange={event => {
          setClearApiKey(event.target.checked)
          if (event.target.checked) setKey('')
        }} /> Clear stored key</label>}
      </>}
      {settings.provider === 'gemini' && <p className="cap">Gemini supports a limited free tier for eligible projects and models, including the default Flash-Lite model. Check your project's limits in AI Studio; free usage is not unlimited. Free-tier inputs may be used by Google to improve its products. Kella sends a redacted evidence summary, excluding raw mail and logs. <a href="https://ai.google.dev/gemini-api/docs/pricing" target="_blank" rel="noreferrer">Pricing and data use</a> · <a href="https://aistudio.google.com/rate-limit" target="_blank" rel="noreferrer">Project limits</a></p>}
      <div className="actions">
        <button className="btn primary" disabled={save.isPending || (!draft && !key && !clearApiKey)}>Save provider settings</button>
        <button type="button" className="btn" disabled={test.isPending || !!draft || !!key}
          title={draft || key ? 'Save first, then test' : 'Send one tiny prompt with your saved key'}
          onClick={() => test.mutate()}>Test connection</button>
      </div>
      {save.error && <p role="alert">{save.error.message}</p>}
      {save.isSuccess && !draft && <p role="status">Provider settings saved.</p>}
      {test.isPending && <p role="status">Testing with your key…</p>}
      {test.error && <p role="alert">{test.error.message}</p>}
      {test.isSuccess && <p role="status">Connection works — {test.data.provider} / {test.data.model} replied “{test.data.reply}”.</p>}
    </form>}
    <McpTokenPanel />
  </div>
}

function McpTokenPanel() {
  const cache = useQueryClient()
  const state = useQuery({ queryKey: ['mcpTokenState'], queryFn: api.mcpTokenState })
  const [token, setToken] = useState<string | null>(null)
  const create = useMutation({
    mutationFn: api.createMcpToken,
    onSuccess: async data => {
      setToken(data.token)
      await cache.invalidateQueries({ queryKey: ['mcpTokenState'] })
    },
  })
  const revoke = useMutation({
    mutationFn: api.revokeMcpToken,
    onSuccess: async () => {
      setToken(null)
      await cache.invalidateQueries({ queryKey: ['mcpTokenState'] })
    },
  })
  return <section className="panel" aria-label="MCP access">
    <h2>MCP access (read-only)</h2>
    <p className="cap">Connect your own AI assistant (Claude, Cursor and other MCP clients) to ask about
      your servers, monitors and incidents. The token can only read — it cannot block, unblock or
      change anything. Endpoint: <code>POST /mcp</code> with this token as a Bearer header.</p>
    {state.data?.hasToken && !token && <p role="status">A token is active. Creating a new one replaces it.</p>}
    {token && <p role="status">Copy this token now — it is shown once: <code>{token}</code></p>}
    <div className="actions">
      <button className="btn" disabled={create.isPending} onClick={() => create.mutate()}>
        {state.data?.hasToken ? 'Replace token' : 'Create token'}</button>
      {state.data?.hasToken && <button className="btn" disabled={revoke.isPending}
        onClick={() => revoke.mutate()}>Revoke token</button>}
    </div>
    {create.error && <p role="alert">{create.error.message}</p>}
    {revoke.error && <p role="alert">{revoke.error.message}</p>}
  </section>
}
