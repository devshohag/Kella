import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { api, type ReportSummarySettings } from '../api'

export function ReportSummaries() {
  const cache = useQueryClient()
  const [draft, setDraft] = useState<ReportSummarySettings['schedule'] | null>(null)
  const query = useQuery({ queryKey: ['reportSummarySettings'], queryFn: api.reportSummarySettings })
  const save = useMutation({
    mutationFn: api.saveReportSummarySettings,
    onSuccess: async () => {
      await cache.invalidateQueries({ queryKey: ['reportSummarySettings'] })
      setDraft(null)
    },
  })
  const settings = query.data
  const schedule = draft ?? settings?.schedule
  return <section className="panel"><h2>Scheduled report emails</h2>
    {query.isPending && <p role="status">Loading summary settings…</p>}
    {query.error && <p role="alert">{query.error.message}</p>}
    {settings && schedule && <>
      <p>{settings.timeZone} · {settings.smtpConfigured ? 'SMTP configured' : 'SMTP setup required for delivery'}</p>
      <form className="row" onSubmit={event => { event.preventDefault(); save.mutate(schedule) }}>
        <label><input type="checkbox" checked={schedule.daily}
          onChange={e => setDraft({ ...schedule, daily: e.target.checked })} />Daily</label>
        <label><input type="checkbox" checked={schedule.weekly}
          onChange={e => setDraft({ ...schedule, weekly: e.target.checked })} />Weekly</label>
        <label><input type="checkbox" checked={schedule.includeAi}
          onChange={e => setDraft({ ...schedule, includeAi: e.target.checked })} />Include available AI explanations</label>
        <label>Send at <input type="time" required value={schedule.sendAt.slice(0, 5)}
          onChange={e => setDraft({ ...schedule, sendAt: e.target.value + ':00' })} /></label>
        <label>Recipients <select multiple value={schedule.recipients} required={schedule.daily || schedule.weekly}
          onChange={e => setDraft({ ...schedule, recipients: Array.from(e.target.selectedOptions, option => option.value) })}>
          {settings.contacts.map(contact => <option key={contact.id} value={contact.id}>{contact.name} ({contact.email})</option>)}
        </select></label>
        <button className="btn primary" disabled={!draft || save.isPending}>Save schedule</button>
      </form>
      {save.error && <p role="alert">{save.error.message}</p>}
      {save.isSuccess && !draft && <p role="status">Summary schedule saved.</p>}
      {!!settings.deliveries.length && <table><caption>Recent summary deliveries</caption>
        <thead><tr><th>Period</th><th>Recipient</th><th>Status</th><th>Attempts</th></tr></thead>
        <tbody>{settings.deliveries.map(row => <tr key={`${row.periodKey}:${row.recipientEmail}`}>
          <td>{row.periodKey}</td><td>{row.recipientEmail}</td><td>{row.status}</td><td>{row.attempts}</td>
        </tr>)}</tbody>
      </table>}
    </>}
  </section>
}
