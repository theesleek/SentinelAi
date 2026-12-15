import React, { useEffect } from 'react';
import { useLocation } from 'react-router-dom';
import { siteConfig } from '../config/siteConfig';

const objectives = [
  'Centralize security monitoring',
  'Identify anomalous events',
  'Assess behavioural risk',
  'Analyze threats and entity relationships',
  'Explain model outputs where supported',
  'Assist investigations with contextual AI',
  'Recommend and simulate incident responses',
  'Generate investigation reports',
];

const challenges = [
  'Security monitoring is often split across disconnected tools.',
  'Related events can be difficult to correlate into an incident.',
  'Suspicious user behaviour may be hard to distinguish from normal activity.',
  'Investigations require analysts to gather evidence manually.',
  'Entity relationships and possible attack paths can be difficult to see.',
  'Slow investigation and reporting can delay response planning.',
];

const modules = [
  {
    name: 'Security Event Ingestion',
    detail: 'Uploads CSV log or transaction data, maps supported column names to canonical event fields, and stores normalized events in SQLite.',
  },
  {
    name: 'Anomaly Detection',
    detail: 'The default detector uses a scikit-learn Isolation Forest baseline to score and classify events. If no trained artifact is available, the detector fits on the incoming batch; those outputs still need validation on representative data.',
  },
  {
    name: 'CIC-IDS2017 Binary Baseline',
    detail: 'An optional 77-feature BENIGN-vs-DDoS Random Forest endpoint is available for demonstration. The pilot source provenance is unverified and independent-capture validation is outstanding; it is not a production-validated detector.',
  },
  {
    name: 'Behavioural Analytics / UEBA',
    detail: 'Analyzes stored entity events against behavioural patterns and returns deviation scores, statuses, and reasons for suspicious activity.',
  },
  {
    name: 'Risk Assessment',
    detail: 'Combines anomaly and behavioural scores into a weighted entity/event risk assessment with severity bands and contributing factors. Scores are indicators, not calibrated probabilities.',
  },
  {
    name: 'Attack Graph',
    detail: 'Builds a NetworkX graph from entities and event fields, then supports neighbourhood, path, and centrality queries. The frontend visualizes graph results with React Flow; derived links are heuristic, not proof of an attack.',
  },
  {
    name: 'Explainable AI',
    detail: 'Uses SHAP to explain feature contributions for fitted supported models. Explanations may be unavailable when a compatible fitted model or event data is missing.',
  },
  {
    name: 'Alert Correlation',
    detail: 'Correlates stored events into alerts for review, with alert details, severity/status filters, statistics, and status updates.',
  },
  {
    name: 'AI Security Copilot',
    detail: 'Retrieves relevant stored event, alert, entity, and graph context before requesting a response from the Groq API. A backend Groq API key is required; responses depend on the retrieved context and external service.',
  },
  {
    name: 'Incident Response',
    detail: 'Policy rules recommend actions for alerts and support approval/status tracking and audit history. Execution is simulated only; it does not change external systems.',
  },
  {
    name: 'Reporting',
    detail: 'Generates downloadable ReportLab PDFs with incident summaries, findings, risk context, timelines, graph context, and response-action status.',
  },
  {
    name: 'Command Dashboard',
    detail: 'Loads event, alert, and graph metrics from backend APIs and presents alert severity and system overview charts.',
  },
];

const architecture = [
  ['Frontend', 'React, Vite, Tailwind CSS, Framer Motion'],
  ['Backend API', 'Python and FastAPI'],
  ['Persistence', 'SQLite for events and application records'],
  ['Machine learning', 'scikit-learn and SHAP'],
  ['Graph analytics', 'NetworkX'],
  ['AI integration', 'Groq API, configured on the backend'],
  ['Visualizations', 'Recharts and React Flow'],
  ['PDF reports', 'ReportLab'],
];

const workflow = [
  'CSV ingestion',
  'Normalization and persistence',
  'Anomaly detection',
  'Behavioural analysis',
  'Risk assessment',
  'Alert correlation',
  'Graph investigation',
  'Contextual AI assistance',
  'Response recommendation',
  'Response simulation',
  'PDF reporting',
];

const limitations = [
  'Auth0 protects the API when tenant configuration and permissions are correctly provisioned; hosted tenant setup has not been verified.',
  'The optional CIC-IDS2017 BENIGN-vs-DDoS model is experimental, its source provenance is unverified, and independent-capture validation is outstanding. It is not a validated production detector.',
  'Detection performance has not been established against independent, representative labelled datasets. The bundled CIC-IDS2017 Random Forest artifact is experimental and must not be treated as a validated production model.',
  'Risk scores are weighted indicators, not calibrated probabilities.',
  'Copilot responses require a configured backend GROQ_API_KEY and availability of the Groq service.',
  'Response actions are simulated and do not execute in external infrastructure.',
  'SQLite is the current database implementation; deployment persistence depends on persistent storage being configured.',
];

const Section = ({ eyebrow, title, children, className = '', id }) => (
  <section id={id} className={`rounded-2xl border border-border/50 bg-surface/70 p-5 sm:p-7 ${className}`}>
    {eyebrow && <p className="mb-2 text-xs font-mono tracking-widest text-primary">{eyebrow}</p>}
    <h2 className="mb-4 text-xl font-bold text-foreground sm:text-2xl">{title}</h2>
    {children}
  </section>
);

export const AboutTeamPage = () => {
  const location = useLocation();

  useEffect(() => {
    if (location.hash !== '#mission') return undefined;

    const frame = window.requestAnimationFrame(() => {
      document.getElementById('mission')?.scrollIntoView({
        behavior: 'smooth',
        block: 'start',
      });
    });

    return () => window.cancelAnimationFrame(frame);
  }, [location.hash]);

  return (
  <div className="mx-auto flex w-full max-w-6xl flex-col gap-6 py-8 sm:py-12">
    <section className="rounded-2xl border border-primary/20 bg-gradient-to-br from-primary/10 via-surface/80 to-surface/60 p-6 sm:p-9">
      <p className="mb-2 text-xs font-mono tracking-widest text-primary">ABOUT PROJECT</p>
      <h1 className="mb-4 text-3xl font-bold text-foreground sm:text-4xl">SentinelAI X</h1>
      <p className="max-w-4xl text-sm leading-relaxed text-foreground/75 sm:text-base">
        SentinelAI X is a demonstration platform for cybersecurity analytics, fraud intelligence,
        and incident investigation. It brings security data review, investigation, risk
        assessment, and response planning into one interface so analysts can explore events,
        entities, and alerts through a connected workflow.
      </p>
      <a
        href="https://github.com/theesleek/SentinelAi"
        target="_blank"
        rel="noopener noreferrer"
        className="mt-6 inline-flex min-h-11 items-center rounded-lg border border-primary/40 bg-primary/10 px-4 py-2 text-sm font-semibold text-primary transition-colors hover:bg-primary/20 focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary"
      >
        View GitHub Repository
      </a>
    </section>

    <Section eyebrow="A / PROJECT OVERVIEW" title="One workflow for security intelligence">
      <p className="text-sm leading-relaxed text-foreground/70">
        The project addresses the practical gap between collecting security data and acting on
        it. SentinelAI X normalizes supported CSV records, applies anomaly and behavioural
        analysis, combines findings into risk indicators, and provides alert, graph, Copilot,
        response-planning, and report views. Analysis stages are coordinated through the
        application pipeline and backend APIs; outputs remain subject to the limitations below.
      </p>
    </Section>

    <div className="grid gap-6 lg:grid-cols-2">
      <Section eyebrow="B / PROBLEM STATEMENT" title="Challenges addressed">
        <ul className="space-y-3">
          {challenges.map((challenge) => (
            <li key={challenge} className="flex gap-3 text-sm leading-relaxed text-foreground/70">
              <span aria-hidden="true" className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-primary" />
              <span>{challenge}</span>
            </li>
          ))}
        </ul>
      </Section>

      <Section id="mission" eyebrow="C / PROJECT OBJECTIVES" title="What the platform brings together">
        <ul className="grid gap-3 sm:grid-cols-2">
          {objectives.map((objective) => (
            <li key={objective} className="rounded-lg border border-border/50 bg-background/40 p-3 text-sm text-foreground/75">
              {objective}
            </li>
          ))}
        </ul>
      </Section>
    </div>

    <Section eyebrow="D / CORE MODULES" title="Implemented capabilities">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {modules.map((module, index) => (
          <article key={module.name} className="rounded-xl border border-border/50 bg-background/40 p-4">
            <p className="mb-2 text-[10px] font-mono tracking-widest text-primary">
              {String(index + 1).padStart(2, '0')}
            </p>
            <h3 className="mb-2 text-sm font-semibold text-foreground">{module.name}</h3>
            <p className="text-xs leading-relaxed text-foreground/65 sm:text-sm">{module.detail}</p>
          </article>
        ))}
      </div>
    </Section>

    <Section eyebrow="E / SYSTEM ARCHITECTURE" title="Application stack and data flow">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {architecture.map(([layer, technologies]) => (
          <div key={layer} className="rounded-lg border border-border/50 bg-background/40 p-4">
            <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-foreground">{layer}</h3>
            <p className="text-xs leading-relaxed text-foreground/65">{technologies}</p>
          </div>
        ))}
      </div>
      <p className="mt-5 text-sm leading-relaxed text-foreground/70">
        The React frontend sends requests to FastAPI and renders the returned data. CSV uploads
        are parsed and normalized by the backend, then persisted in SQLite. Frontend pipeline
        stages call backend APIs for detection, behavioural analysis, risk, graph updates, and
        alert correlation. Dashboard, investigation, and report views retrieve those stored or
        computed results; Copilot retrieves relevant context before calling Groq.
      </p>
    </Section>

    <Section eyebrow="F / END-TO-END WORKFLOW" title="From telemetry to investigation report">
      <ol className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
        {workflow.map((step, index) => (
          <li key={step} className="flex items-center gap-3 rounded-lg border border-border/50 bg-background/40 p-3">
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-primary/10 font-mono text-xs text-primary">
              {String(index + 1).padStart(2, '0')}
            </span>
            <span className="text-sm text-foreground/75">{step}</span>
          </li>
        ))}
      </ol>
    </Section>

    <div className="grid gap-6 lg:grid-cols-2">
      <Section eyebrow="G / PROJECT SCOPE" title="Demonstration-oriented security workflows">
        <p className="text-sm leading-relaxed text-foreground/70">
          Current scope includes security analytics and investigation, AI-assisted threat
          intelligence, explainable anomaly analysis where supported, graph-based threat
          visualization, and incident response planning. Response execution is simulated,
          not autonomous production SOAR.
        </p>
      </Section>

      <Section eyebrow="H / CURRENT LIMITATIONS" title="Important context">
        <ul className="space-y-3">
          {limitations.map((limitation) => (
            <li key={limitation} className="flex gap-3 text-sm leading-relaxed text-foreground/70">
              <span aria-hidden="true" className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-amber-400" />
              <span>{limitation}</span>
            </li>
          ))}
        </ul>
      </Section>
    </div>

    <Section eyebrow="I / PROJECT CONTRIBUTORS" title="People behind the project">
      <div className="grid gap-4 md:grid-cols-3">
        {siteConfig.attribution.team.map((member, index) => (
          <article
            key={member.name}
            className={`rounded-xl border p-4 sm:p-5 ${
              index === 0
                ? 'border-primary/40 bg-primary/5'
                : 'border-border/50 bg-background/40'
            }`}
          >
            <h3 className="text-base font-semibold text-foreground">{member.name}</h3>
            <p className="mt-1 text-sm font-medium text-primary">{member.designation}</p>
            <p className="mt-3 text-sm leading-relaxed text-foreground/70">{member.contribution}</p>
          </article>
        ))}
      </div>
    </Section>

    <Section eyebrow="J / TEAM" title="Team">
      <ul className="divide-y divide-border/60 sm:grid sm:grid-cols-3 sm:divide-y-0 sm:divide-x">
        {['Rishi Srivastava', 'Rishab', 'Anshika'].map((name) => (
          <li key={name} className="py-3 text-sm font-medium text-foreground/85 sm:px-4 sm:first:pl-0 sm:last:pr-0">
            {name}
          </li>
        ))}
      </ul>
    </Section>
  </div>
  );
};
