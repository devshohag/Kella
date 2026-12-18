import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { api } from '../api'
import styles from './Login.module.css'

// Lite step L7: card-free signup. With ?license= it attaches an AppSumo
// license; without, it is the direct Lite Tier 1 signup.
export function Signup() {
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const license = params.get('license')
  const [name, setName] = useState('')
  const [organizationName, setOrganizationName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')

  const [verifyNotice, setVerifyNotice] = useState<string | null>(null)
  const signup = useMutation({
    mutationFn: () => api.signup({ name, email, password, organizationName, licenseKey: license }),
    onSuccess: (result) => {
      if (result.emailVerificationRequired) {
        setVerifyNotice(result.emailSent
          ? `Account created. We sent a verification link to ${email} — open it before enrolling a server, then sign in.`
          : 'Account created, but the verification email could not be sent yet. Sign in and use the resend option, or contact support.')
      } else {
        navigate('/login?appsumo=created', { replace: true })
      }
    },
  })

  return (
    <div className={styles.page}>
      <form className={styles.card} onSubmit={(e) => { e.preventDefault(); signup.mutate() }}>
        <div className={styles.brand}><span>Kella</span></div>
        <h1 className={styles.title}>Create your account</h1>
        <p className="sub">
          {license
            ? 'Your AppSumo license is ready. Create your account to activate it — no card needed.'
            : 'Protect your Linux servers in one command. No card needed.'}
        </p>
        <label className={styles.field}>
          <span>Your name</span>
          <input value={name} onChange={(e) => setName(e.target.value)} autoComplete="name" autoFocus required />
        </label>
        <label className={styles.field}>
          <span>Organization</span>
          <input value={organizationName} onChange={(e) => setOrganizationName(e.target.value)} autoComplete="organization" required />
        </label>
        <label className={styles.field}>
          <span>Email</span>
          <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" required />
        </label>
        <label className={styles.field}>
          <span>Password <em className={styles.optional}>at least 10 characters</em></span>
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)}
            autoComplete="new-password" minLength={10} required />
        </label>
        {signup.isError && <p className="error">{signup.error.message}</p>}
        {verifyNotice && <p className="sub" role="status">{verifyNotice}</p>}
        <button className={`btn primary ${styles.submit}`} type="submit" disabled={signup.isPending}>
          {signup.isPending ? 'Creating…' : 'Create account'}
        </button>
        <p className="sub">Already have an account? <Link to="/login">Sign in</Link></p>
      </form>
    </div>
  )
}
