import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { api, type AiProviderSettings } from '../api'

const names: Record<string, string> = { openai: 'OpenAI', anthropic: 'Anthropic', gemini: 'Gemini', ollama: 'Ollama' }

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

  return <div className="page"><h1>AI provider settings</h1>
    {query.isPending && <p role="status">Loading provider settings…</p>}
    {query.error && <p role="alert">{query.error.message}</p>}
    {settings && <form className="panel" onSubmit={event => {
      event.preventDefault()
      save.mutate({ enabled: settings.enabled, provider: settings.provider, model: settings.model,
        apiKey: key || null, clearApiKey })
    }}>
      <label><input type="checkbox" checked={settings.enabled}
        onChange={e => setDraft({ ...settings, enabled: e.target.checked })} /> Enable incident analysis</label>
      <label>Provider<select value={settings.provider} onChange={event => {
        const provider = event.target.value
        setDraft({ ...settings, provider, model: settings.models[provider],
          hasKey: query.data?.provider === provider && query.data.hasKey })
        setKey('')
        setClearApiKey(false)
      }}>
        {Object.keys(settings.models).map(provider => <option key={provider} value={provider}>{names[provider] ?? provider}</option>)}
      </select></label>
      <label>Model<input required maxLength={96} value={settings.model}
        onChange={event => setDraft({ ...settings, model: event.target.value })} /></label>
      {settings.provider !== 'ollama' && <>
        <label>{settings.hasKey ? 'Replace API key' : 'API key'}<input type="password" autoComplete="new-password" value={key}
          maxLength={4096} disabled={clearApiKey} onChange={event => setKey(event.target.value)} /></label>
        {settings.hasKey && <label><input type="checkbox" checked={clearApiKey} onChange={event => {
          setClearApiKey(event.target.checked)
          if (event.target.checked) setKey('')
        }} /> Clear stored key</label>}
      </>}
      <button className="btn primary" disabled={save.isPending || (!draft && !key && !clearApiKey)}>Save provider settings</button>
      {save.error && <p role="alert">{save.error.message}</p>}
      {save.isSuccess && !draft && <p role="status">Provider settings saved.</p>}
    </form>}
  </div>
}
