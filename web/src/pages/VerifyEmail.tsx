import { useMutation } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api } from '../api'
import styles from './Login.module.css'

// Email verification landing for direct Lite signup (AppSumo buyers skip it).
export function VerifyEmail() {
  const [params] = useSearchParams()
  const token = params.get('token') ?? ''
  const [email, setEmail] = useState('')
  const verify = useMutation({ mutationFn: () => api.verifyEmail(token) })
  const resend = useMutation({ mutationFn: () => api.resendVerification(email) })
  const started = useRef(false)
  useEffect(() => {
    if (token && !started.current) { started.current = true; verify.mutate() }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token])

  return (
    <div className={styles.page}>
      <div className={styles.card}>
        <div className={styles.brand}><span>Kella</span></div>
        <h1 className={styles.title}>Verify your email</h1>
        {verify.isPending && <p className="sub">Checking your link…</p>}
        {verify.isSuccess && (
          <>
            <p className="sub" role="status">
              {verify.data.email} is verified. You can now enroll servers.
            </p>
            <p className="sub"><Link to="/login">Sign in</Link></p>
          </>
        )}
        {(verify.isError || !token) && (
          <>
            <p className="error" role="alert">
              {verify.error?.message ?? 'This verification link is missing its token.'}
            </p>
            <form onSubmit={(e) => { e.preventDefault(); resend.mutate() }}>
              <label className={styles.field}>
                <span>Email</span>
                <input type="email" value={email} onChange={(e) => setEmail(e.target.value)}
                  autoComplete="email" required />
              </label>
              <button className={`btn primary ${styles.submit}`} type="submit"
                disabled={resend.isPending || !email}>
                {resend.isPending ? 'Sending…' : 'Send a new link'}
              </button>
            </form>
            {resend.isSuccess && <p className="sub" role="status">{resend.data.message}</p>}
            {resend.isError && <p className="error">{resend.error.message}</p>}
          </>
        )}
      </div>
    </div>
  )
}
