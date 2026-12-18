import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../api'

const messages = {
  Disabled: 'AI explanations are off. Add your own provider key in AI settings to enable them — protection and alerts work without AI.',
  Pending: 'Waiting for analysis.',
  Running: 'Generating analysis…',
  Failed: 'An explanation could not be generated.',
  Unsupported: 'The configured provider is unavailable.',
  Succeeded: '',
}

export function IncidentAnalysis({ id, canRegenerate }: { id: string; canRegenerate: boolean }) {
  const client = useQueryClient()
  const query = useQuery({
    queryKey: ['incidentAnalysis', id],
    queryFn: () => api.incidentAnalysis(id),
    refetchInterval: query => ['Pending', 'Running'].includes(query.state.data?.status ?? '') ? 4_000 : false,
  })
  const regenerate = useMutation({
    mutationFn: () => api.regenerateIncidentAnalysis(id),
    onSuccess: () => client.invalidateQueries({ queryKey: ['incidentAnalysis', id] }),
  })
  const explanation = query.data?.analysis

  return <section className="panel" aria-label="AI-generated analysis">
    <div className="panel-head">
      <h2>Explain with AI</h2>
      {canRegenerate && query.data?.enabled && !['Pending', 'Running'].includes(query.data.status) &&
        <button className="btn" disabled={regenerate.isPending} onClick={() => regenerate.mutate()}>Explain with AI</button>}
    </div>
    {query.isPending && <p role="status">Loading analysis…</p>}
    {query.error && <p role="alert">{query.error.message}</p>}
    {regenerate.error && <p role="alert">{regenerate.error.message}</p>}
    {query.data && messages[query.data.status] && <p role="status">{messages[query.data.status]}</p>}
    {explanation && <>
      <p className="cap">AI-generated from incident facts — check before acting. Confidence {explanation.confidence}{query.data?.model ? ` · ${query.data.model}` : ''}</p>
      <h3>What happened</h3><p>{explanation.whatHappened}</p>
      <h3>Impact</h3><p>{explanation.impact}</p>
      {explanation.recommendedActions.length > 0 && <><h3>Suggested follow-up</h3>
        <ul>{explanation.recommendedActions.map((item, index) => <li key={index}>{item}</li>)}</ul></>}
      <h3>Customer note</h3><p>{explanation.customerNote}</p>
      {explanation.evidenceReferences?.length > 0 && <details><summary>Evidence references</summary>
        <ul>{explanation.evidenceReferences.map(reference => <li key={reference}><code>{reference}</code></li>)}</ul>
      </details>}
    </>}
  </section>
}
