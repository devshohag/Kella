import { useRef } from 'react'
import { Link } from 'react-router-dom'
import styles from './Landing.module.css'

const coverage = [
  { icon: '▤', label: 'Server health' },
  { icon: '✉', label: 'Mail security' },
  { icon: '◫', label: 'Web traffic' },
  { icon: '⌁', label: 'Call center activity' },
]

const steps = [
  { title: 'Connect a server', description: 'Install the agent and check which services it detects.' },
  { title: 'Review what happened', description: 'Open the incident to see the evidence and affected customer.' },
  { title: 'Decide how to respond', description: 'Review proposed actions and approve them when needed.' },
]

function DashboardPreview() {
  return <figure id="product" className={styles.preview} aria-label="Sample Kella dashboard showing a mail incident awaiting approval">
    <div className={styles.frame}>
      <div className={styles.console}>
        <div className={styles.consoleTop}>
          <span className={styles.consoleBrand}><i aria-hidden="true" />Kella dashboard</span>
          <span className={styles.sample}>Sample data</span>
        </div>
        <div className={styles.consoleBody}>
          <p className={styles.overline}>Overview</p>
          <h2>One incident needs review</h2>
          <div className={styles.readouts}>
            <div className={styles.metric}><strong className={styles.green}>3 / 4</strong><span>Servers online</span></div>
            <div className={styles.metric}><strong>3</strong><span>Tenants</span></div>
            <div className={styles.metric}><strong className={styles.amber}>1</strong><span>Awaiting approval</span></div>
          </div>
          <div className={styles.signal}>
            <div className={styles.signalTop}>
              <span className={styles.signalType}><i aria-hidden="true" />Mail Guard</span>
              <span>Incident #2041</span>
            </div>
            <h3>Unusual outbound mail volume</h3>
            <p>Billing mailbox on mail-02 · One customer affected</p>
            <div className={styles.signalFooter}>
              <span>Proposed action: Hold outbound mail</span>
              <span className={styles.review}>Needs approval</span>
            </div>
          </div>
          <p className={styles.consoleBottom}><i aria-hidden="true" />Agent heartbeat · mail-02</p>
        </div>
      </div>
    </div>
    <figcaption>Incident evidence, customer impact and approval in one view.</figcaption>
  </figure>
}

export function Landing() {
  const demo = useRef<HTMLDialogElement>(null)

  return <div className={`public-theme ${styles.page}`}>
    <header className={styles.top}>
      <div className={`${styles.wrap} ${styles.nav}`}>
        <Link to="/" className={styles.wordmark} aria-label="Kella home">
          <span className={styles.mark} aria-hidden="true" />Kella
        </Link>
        <nav className={styles.navlinks} aria-label="Main navigation">
          <a href="#product">Product preview</a>
          <a href="#coverage">Coverage</a>
          <a href="#workflow">How it works</a>
        </nav>
        <div className={styles.navActions}>
          <Link className={styles.signIn} to="/login">Sign in</Link>
          <button type="button" className={`${styles.button} ${styles.small}`} onClick={() => demo.current?.showModal()}>
            Explore the demo <span className={styles.arrow} aria-hidden="true">↗</span>
          </button>
        </div>
      </div>
    </header>
    <main>
      <section className={styles.hero} aria-labelledby="hero-title">
        <div className={`${styles.wrap} ${styles.heroWrap}`}>
          <div>
            <p className={styles.category}>Security monitoring and response</p>
            <h1 id="hero-title">Security for the <em>servers you run.</em></h1>
            <p className={styles.lead}>
              Monitor servers, email, websites and call center systems from one dashboard.
              See what changed, who’s affected and what needs your approval.
            </p>
            <div className={styles.actions}>
              <button type="button" className={styles.button} onClick={() => demo.current?.showModal()}>
                Explore the demo <span className={styles.arrow} aria-hidden="true">↗</span>
              </button>
              <a className={styles.subaction} href="#coverage">
                See what Kella monitors <span className={styles.arrow} aria-hidden="true">↓</span>
              </a>
            </div>
            <p className={styles.audience}>For hosting teams, mail operators and call centers.</p>
          </div>
          <DashboardPreview />
        </div>
      </section>
      <section className={styles.coverage} id="coverage" aria-label="Monitoring coverage">
        <div className={styles.wrap}>
          <div className={styles.coverageTitle}>What Kella monitors</div>
          {coverage.map(item => <div className={styles.guard} key={item.label}>
            <span className={styles.icon} aria-hidden="true"><span>{item.icon}</span></span>{item.label}
          </div>)}
        </div>
      </section>
      <section className={styles.how} id="workflow">
        <div className={styles.wrap}>
          <h2>From server activity to a response</h2>
          <div className={styles.steps}>
            {steps.map(step => <div className={styles.step} key={step.title}>
              <strong>{step.title}</strong>
              <p>{step.description}</p>
            </div>)}
          </div>
        </div>
      </section>
    </main>
    <dialog className={styles.dialog} ref={demo} aria-labelledby="demo-title">
      <h2 id="demo-title">See a Kella incident</h2>
      <p>The sample dashboard shows how unusual outbound mail becomes an incident with a proposed response.</p>
      <div className={styles.actions}>
        <a className={styles.button} href="#product" onClick={() => demo.current?.close()}>View sample dashboard</a>
        <form method="dialog"><button type="submit" className={`${styles.button} ${styles.small}`}>Close</button></form>
      </div>
    </dialog>
  </div>
}
