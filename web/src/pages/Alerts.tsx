import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { api, type AlertContact, type AlertRoute, type OnCallPolicy, type SshRuleParameters } from '../api'
import { alertChannelsForEdition, playbookActionsForEdition, ruleVisibleInEdition, type Edition } from '../edition'

const deliveryChannels = ['telegram', 'email', 'whatsapp', 'voice'] as const

const channelLabels: Record<string, string> = {
  whatsapp: 'WhatsApp', googlechat: 'Google Chat', pagerduty: 'PagerDuty', opsgenie: 'Opsgenie',
}
const channelLabel = (channel: string) =>
  channelLabels[channel] ?? channel[0].toUpperCase() + channel.slice(1)

const orgChannelKinds = [
  { value: 'slack', label: 'Slack', placeholder: 'https://hooks.slack.com/services/…' },
  { value: 'discord', label: 'Discord', placeholder: 'https://discord.com/api/webhooks/…' },
  { value: 'teams', label: 'Microsoft Teams', placeholder: 'https://…webhook.office.com/…' },
  { value: 'googlechat', label: 'Google Chat', placeholder: 'https://chat.googleapis.com/v1/spaces/…' },
  { value: 'pagerduty', label: 'PagerDuty', placeholder: 'https://events.pagerduty.com/v2/enqueue' },
  { value: 'opsgenie', label: 'Opsgenie', placeholder: 'https://api.opsgenie.com/v2/alerts' },
  { value: 'webhook', label: 'Webhook', placeholder: 'https://example.com/hook' },
] as const

function ContactEditor({ contact, onSaved, isLite }: { contact: AlertContact; onSaved: () => Promise<void>; isLite: boolean }) {
  const [draft, setDraft] = useState<AlertContact | null>(null)
  const values = draft ?? contact
  const save = useMutation({ mutationFn: api.saveAlertContact, onSuccess: async () => { await onSaved(); setDraft(null) } })
  return <tr>
    <td>{contact.name}<div className="cap">{contact.email}</div></td>
    {!isLite && <td><input type="tel" aria-label={`Phone for ${contact.name}`} value={values.phone ?? ''} maxLength={16}
      onChange={e => setDraft({ ...values, phone: e.target.value })} /></td>}
    <td><input aria-label={`Telegram chat for ${contact.name}`} inputMode="numeric" value={values.telegramChatId ?? ''} maxLength={19}
      onChange={e => setDraft({ ...values, telegramChatId: e.target.value })} /></td>
    <td><button className="btn" disabled={!draft || save.isPending} onClick={() => save.mutate(values)}>Save contact</button>
      {save.error && <p role="alert">{save.error.message}</p>}</td>
  </tr>
}

function OnCall({ userId, edition }: { userId: string; edition: Edition | undefined }) {
  const isLite = edition === 'lite'
  const qc = useQueryClient()
  const query = useQuery({ queryKey: ['onCall'], queryFn: api.onCall })
  const [draft, setDraft] = useState<OnCallPolicy | null>(null)
  const [channel, setChannel] = useState('')
  const refresh = () => qc.invalidateQueries({ queryKey: ['onCall'] })
  const save = useMutation({ mutationFn: api.saveOnCall, onSuccess: async () => { await refresh(); setDraft(null) } })
  const test = useMutation({ mutationFn: api.testAlert })
  if (query.isPending) return <p role="status">Loading on-call settings…</p>
  if (query.error) return <p role="alert">{query.error.message}</p>
  const { contacts, configured, policy } = query.data
  const values = draft ?? policy
  const self = contacts.find(c => c.id === userId)
  const destination = channel === 'email' ? self?.email : channel === 'telegram' ? self?.telegramChatId : self?.phone

  return <>
    <section className="panel">
      <h2>On-call and quiet hours</h2>
      <form onSubmit={event => { event.preventDefault(); save.mutate(values) }}>
        <div className="row">
          <label>Time zone <input value={values.timeZone} required onChange={e => setDraft({ ...values, timeZone: e.target.value })} /></label>
          <label>Quiet from <input type="time" value={values.quietStart?.slice(0, 5) ?? ''}
            onChange={e => setDraft({ ...values, quietStart: e.target.value ? e.target.value + ':00' : null })} /></label>
          <label>Quiet until <input type="time" value={values.quietEnd?.slice(0, 5) ?? ''}
            onChange={e => setDraft({ ...values, quietEnd: e.target.value ? e.target.value + ':00' : null })} /></label>
          <label>Escalate after (minutes) <input type="number" required min={1} max={1440}
            value={Number.isNaN(values.escalationMinutes) ? '' : values.escalationMinutes}
            onChange={e => setDraft({ ...values, escalationMinutes: e.target.valueAsNumber })} /></label>
          <label>Remind every (minutes) <input type="number" min={5} max={1440}
            value={values.reminderMinutes ?? 30}
            onChange={e => setDraft({ ...values, reminderMinutes: e.target.valueAsNumber })} /></label>
          <label>Max reminders <input type="number" min={0} max={20}
            value={values.reminderMax ?? 5}
            onChange={e => setDraft({ ...values, reminderMax: e.target.valueAsNumber })} /></label>
        </div>
        <p className="cap">Critical and down incidents bypass quiet hours. Backup responders receive unacknowledged critical and down incidents after the escalation window. Unacknowledged critical incidents also re-alert as reminders until acknowledged or the cap is reached.</p>
        <label>Primary responders<select multiple value={values.primary}
          onChange={e => setDraft({ ...values, primary: Array.from(e.target.selectedOptions, option => option.value) })}>
          {contacts.map(c => <option key={c.id} value={c.id} disabled={values.backup.includes(c.id)}>{c.name}</option>)}
        </select></label>
        <label>Backup responders<select multiple value={values.backup}
          onChange={e => setDraft({ ...values, backup: Array.from(e.target.selectedOptions, option => option.value) })}>
          {contacts.map(c => <option key={c.id} value={c.id} disabled={values.primary.includes(c.id)}>{c.name}</option>)}
        </select></label>
        <button className="btn primary" disabled={!draft || save.isPending}>Save on-call policy</button>
      </form>
      {save.error && <p role="alert">{save.error.message}</p>}
      {save.isSuccess && !draft && <p role="status">On-call policy saved.</p>}
    </section>
    <section className="panel">
      <h2>Responder contacts</h2>
      <table><thead><tr><th>Responder</th>{!isLite && <th>Phone (E.164)</th>}<th>Private Telegram chat ID</th><th>Action</th></tr></thead>
        <tbody>{contacts.map(contact => <ContactEditor key={contact.id} contact={contact} onSaved={refresh} isLite={isLite} />)}</tbody>
      </table>
    </section>
    <section className="panel">
      <h2>Test notification channel</h2>
      <p className="sub">The test uses the contact registered on your account.</p>
      <div className="form-grid"><label className="field">Channel <select value={channel} onChange={e => { setChannel(e.target.value); test.reset() }} disabled={test.isPending}>
        <option value="">Select a channel</option>
        {deliveryChannels.filter(item => !isLite || (item !== 'whatsapp' && item !== 'voice')).map(item => <option key={item} value={item} disabled={!configured[item]}>{item}{configured[item] ? '' : ' (unavailable)'}</option>)}
      </select></label>
      <button className="btn" disabled={!channel || !destination || test.isPending} onClick={() => test.mutate(channel)}>Send test</button></div>
      {channel && !destination && <p role="status">Set a contact on your account first.</p>}
      {test.error && <p role="alert">{test.error.message}</p>}
      {test.isSuccess && <p role="status">The transport accepted the test.</p>}
    </section>
  </>
}

const sshFields = [
  { key: 'failureThreshold', label: 'Failed logins', max: 4096 },
  { key: 'windowMinutes', label: 'Window in minutes', max: 120 },
  { key: 'blockTtlSeconds', label: 'Block duration in seconds', max: 86400 },
] as const

function SshRuleSettings() {
  const qc = useQueryClient()
  const query = useQuery({ queryKey: ['sshRuleParameters'], queryFn: api.sshRuleParameters })
  const [draft, setDraft] = useState<SshRuleParameters | null>(null)
  const save = useMutation({
    mutationFn: api.saveSshRuleParameters,
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['sshRuleParameters'] })
      setDraft(null)
    },
  })
  const values = draft ?? query.data
  return <section className="panel">
    <h2>SSH brute-force detection</h2>
    {query.isPending && <p role="status">Loading SSH settings…</p>}
    {query.error && <p role="alert">{query.error.message}</p>}
    {values && <form onSubmit={event => { event.preventDefault(); if (draft) save.mutate(draft) }}>
      {sshFields.map(({ key, label, max }) => <label key={key}>{label}
        <input type="number" required min={1} max={max} value={Number.isNaN(values[key]) ? '' : values[key]}
          disabled={save.isPending} onChange={event => {
            setDraft({ ...values, [key]: event.target.valueAsNumber })
            save.reset()
          }} />
      </label>)}
      <button className="btn primary" disabled={!draft || save.isPending}>Save SSH settings</button>
    </form>}
    {save.error && <p role="alert">{save.error.message}</p>}
    {save.isSuccess && <p role="status">SSH settings saved.</p>}
  </section>
}

function RuleSettings({ edition }: { edition: Edition | undefined }) {
  const isLite = edition === 'lite'
  const [scope, setScope] = useState('')
  const qc = useQueryClient()
  const workspaces = useQuery({ queryKey: ['workspaces'], queryFn: api.workspaces, enabled: !isLite })
  const customers = useQuery({ queryKey: ['tenants'], queryFn: api.tenants, enabled: !isLite })
  const policies = useQuery({ queryKey: ['rulePolicies', scope], queryFn: () => api.rulePolicies(scope) })
  const save = useMutation({
    mutationFn: api.setRulePolicy,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['rulePolicies'] }),
  })
  const playbook = useMutation({
    mutationFn: api.setPlaybook,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['rulePolicies'] }),
  })
  return <section className="panel">
    <h2>Detection rule policies</h2>
    {!isLite && <label>Scope <select value={scope} onChange={event => setScope(event.target.value)}>
      <option value="">Organization</option>
      <optgroup label="Workspaces">
        {workspaces.data?.map(workspace => <option key={workspace.id} value={`?workspaceId=${encodeURIComponent(workspace.id)}`}>{workspace.name}</option>)}
      </optgroup>
      <optgroup label="Customers">
        {customers.data?.map(customer => <option key={customer.id} value={`?tenantId=${encodeURIComponent(customer.id)}`}>{customer.name}</option>)}
      </optgroup>
    </select></label>}
    {!isLite && workspaces.error && <p role="alert">{workspaces.error.message}</p>}
    {!isLite && customers.error && <p role="alert">{customers.error.message}</p>}
    {policies.isPending && <p role="status">Loading rules…</p>}
    {policies.error && <p role="alert">{policies.error.message}</p>}
    {policies.data && <table>
      <thead><tr><th>Rule</th><th>Policy</th><th>Effective mode</th><th>Playbook actions</th></tr></thead>
      <tbody>{policies.data.filter(rule => ruleVisibleInEdition(rule.code, edition)).map(rule => <tr key={rule.code}>
        <td>{rule.code}</td>
        <td><select aria-label={`Policy for ${rule.code}`} value={rule.mode ?? 'inherit'} disabled={save.isPending}
          onChange={event => save.mutate({ code: rule.code, mode: event.target.value, scope })}>
          <option value="inherit">Default</option>
          <option value="alert-only">Alert only</option>
          <option value="approval-required">Approval required</option>
          <option value="enforce">Enforce</option>
          <option value="disabled">Disabled</option>
        </select></td>
        <td>{rule.effectiveMode}</td>
        <td>{rule.availableActions.length > 0 && <select aria-label={`Playbook actions for ${rule.code}`}
          value={rule.playbookActions === null ? 'default' : rule.playbookActions.length ? 'allow' : 'none'}
          disabled={playbook.isPending}
          onChange={event => playbook.mutate({ code: rule.code, scope,
            actions: event.target.value === 'default' ? null : event.target.value === 'allow' ? playbookActionsForEdition(rule.availableActions, edition) : [] })}>
          <option value="default">Default</option>
          <option value="allow">{playbookActionsForEdition(rule.availableActions, edition).map(action => ({
            block_ip: 'Block IP', hold_sender: 'Hold sender', cap_site_cpu: 'Limit site CPU',
          }[action] ?? action)).join(', ')}</option>
          <option value="none">No actions</option>
        </select>}</td>
      </tr>)}</tbody>
    </table>}
    {save.error && <p role="alert">{save.error.message}</p>}
    {playbook.error && <p role="alert">{playbook.error.message}</p>}
  </section>
}

function IpAllowlistSettings() {
  const qc = useQueryClient()
  const query = useQuery({ queryKey: ['ipAllowlist'], queryFn: api.ipAllowlist })
  const [draft, setDraft] = useState<string | null>(null)
  const save = useMutation({
    mutationFn: api.saveIpAllowlist,
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['ipAllowlist'] })
      setDraft(null)
    },
  })
  return <section className="panel">
    <h2>IP allowlist</h2>
    {query.isPending && <p role="status">Loading IP allowlist…</p>}
    {query.error && <p role="alert">{query.error.message}</p>}
    {query.data && <div className="form-grid">
      <label className="field wide">Protected IP addresses or CIDR ranges, one per line
        <textarea rows={5} value={draft ?? query.data.entries.join('\n')} disabled={save.isPending}
          onChange={event => { setDraft(event.target.value); save.reset() }} />
      </label>
      <button className="btn primary" disabled={draft === null || save.isPending}
        onClick={() => save.mutate((draft ?? '').split('\n').map(line => line.trim()).filter(Boolean))}>Save IP allowlist</button>
      {save.error && <p role="alert">{save.error.message}</p>}
      {save.isSuccess && <p role="status">IP allowlist saved.</p>}
    </div>}
  </section>
}

function OrgChannels() {
  const qc = useQueryClient()
  const query = useQuery({ queryKey: ['alertChannels'], queryFn: api.alertChannels })
  const [kind, setKind] = useState('slack')
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [secret, setSecret] = useState('')
  const refresh = () => qc.invalidateQueries({ queryKey: ['alertChannels'] })
  const add = useMutation({
    mutationFn: () => api.addAlertChannel({ kind, name, url, secret: secret || null }),
    onSuccess: async () => { await refresh(); setName(''); setUrl(''); setSecret('') },
  })
  const remove = useMutation({ mutationFn: api.deleteAlertChannel, onSuccess: refresh })
  const test = useMutation({ mutationFn: api.testAlertChannel })
  return <section className="panel">
    <h2>Chat and incident-tool alerts</h2>
    <p className="sub">Send incident alerts to Slack, Discord, Microsoft Teams, Google Chat, PagerDuty, Opsgenie, or your own signed webhook. Enable the channel in the routing table above.</p>
    {query.error && <p role="alert">{query.error.message}</p>}
    {query.data && query.data.length > 0 && <table>
      <thead><tr><th>Kind</th><th>Name</th><th>URL</th><th>Action</th></tr></thead>
      <tbody>{query.data.map(channel => <tr key={channel.id}>
        <td>{channelLabel(channel.kind)}</td><td>{channel.name || '—'}</td><td className="mono">{channel.url}</td>
        <td>
          <button className="btn" disabled={test.isPending} onClick={() => test.mutate(channel.id)}>Send test</button>
          <button className="btn" disabled={remove.isPending} onClick={() => remove.mutate(channel.id)}>Remove</button>
        </td>
      </tr>)}</tbody>
    </table>}
    {test.error && <p role="alert">{test.error.message}</p>}
    {test.isSuccess && <p role="status">The channel accepted the test.</p>}
    <form onSubmit={event => { event.preventDefault(); add.mutate() }}>
      <div className="row">
        <label>Kind <select value={kind} onChange={e => setKind(e.target.value)}>
          {orgChannelKinds.map(item => <option key={item.value} value={item.value}>{item.label}</option>)}
        </select></label>
        <label>Name <input value={name} onChange={e => setName(e.target.value)} placeholder="Ops channel" /></label>
        <label>Webhook URL <input value={url} onChange={e => setUrl(e.target.value)} required
          placeholder={orgChannelKinds.find(item => item.value === kind)?.placeholder} /></label>
        {kind === 'webhook' && <label>Signing secret <input value={secret} onChange={e => setSecret(e.target.value)}
          placeholder="Optional HMAC secret" /></label>}
        {kind === 'pagerduty' && <label>Routing key <input value={secret} onChange={e => setSecret(e.target.value)} required
          placeholder="Events API integration key" /></label>}
        {kind === 'opsgenie' && <label>API key <input value={secret} onChange={e => setSecret(e.target.value)} required
          placeholder="Opsgenie API key" /></label>}
      </div>
      <button className="btn primary" disabled={add.isPending || !url}>Add channel</button>
    </form>
    {add.error && <p role="alert">{add.error.message}</p>}
  </section>
}

export function Alerts() {
  const qc = useQueryClient()
  const query = useQuery({ queryKey: ['alertSettings'], queryFn: api.alertSettings })
  const me = useQuery({ queryKey: ['me'], queryFn: api.me })
  const edition = useQuery({ queryKey: ['edition'], queryFn: api.edition, retry: false, staleTime: 300_000 })
  const channels = alertChannelsForEdition(edition.data?.edition)
  const canEdit = me.data?.role === 'Owner' || me.data?.role === 'Admin'
  const policy = useQuery({ queryKey: ['actionPolicy'], queryFn: api.actionPolicy, enabled: canEdit })
  const pause = useMutation({
    mutationFn: api.setActionPause,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['actionPolicy'] }),
  })
  const [draft, setDraft] = useState<AlertRoute[] | null>(null)
  const save = useMutation({ mutationFn: api.saveAlertSettings, onSuccess: async () => { await qc.invalidateQueries({ queryKey: ['alertSettings'] }); setDraft(null) } })
  const routes = draft ?? query.data?.routes ?? []
  return <div className="page"><div><h1>Alert settings</h1><p className="sub">Choose which channels receive each severity. Dashboard alerts are always enabled.</p></div>
    {query.error && <p className="error">{query.error.message}</p>}
    <section className="panel"><div className="panel-head"><h2>Severity and channels</h2></div><div className="table-wrap"><table><thead><tr><th>Severity</th>{channels.map(c => <th key={c}>{channelLabel(c)}</th>)}</tr></thead><tbody>{routes.map(route => <tr key={route.severity}><td>{route.severity}</td>{channels.map(channel => <td key={channel}><input type="checkbox" aria-label={`${route.severity} ${channel}`} checked={route.channels.includes(channel)} disabled={!canEdit || channel === 'dashboard' || save.isPending || !query.data?.supportedChannels.includes(channel)} onChange={e => { setDraft(routes.map(r => r.severity === route.severity ? { ...r, channels: e.target.checked ? [...r.channels, channel] : r.channels.filter(c => c !== channel) } : r)); save.reset() }} /></td>)}</tr>)}</tbody></table></div>
      {canEdit && <button className="btn primary" disabled={!draft || save.isPending} onClick={() => save.mutate(routes)}>Save alert routing</button>}
      {save.error && <p className="error">{save.error.message}</p>}{save.isSuccess && <p role="status">Alert routing saved.</p>}
    </section>
    {canEdit && <section className="panel">
      <h2>Emergency action pause</h2>
      <p className="sub">Pause new enforcement actions and queued deliveries. Detection and recovery actions continue.</p>
      {policy.isPending && <p role="status">Loading action policy…</p>}
      {policy.error && <p role="alert">{policy.error.message}</p>}
      {policy.data && <button className="btn" disabled={pause.isPending} onClick={() => pause.mutate(!policy.data.paused)}>
        {policy.data.paused ? 'Resume enforcement' : 'Pause enforcement'}
      </button>}
      {pause.error && <p role="alert">{pause.error.message}</p>}
    </section>}
    {canEdit && edition.data && <RuleSettings edition={edition.data.edition} />}
    {canEdit && <SshRuleSettings />}
    {canEdit && <IpAllowlistSettings />}
    {canEdit && <OrgChannels />}
    {canEdit && me.data && edition.data && <OnCall userId={me.data.id} edition={edition.data.edition} />}
  </div>
}
