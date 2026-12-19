import { riskLevel } from './RingGauge';

const SEGMENTS = 10;

export default function SignalBars({ items }) {
  return (
    <div className="signal-bars" role="img"
      aria-label={`Threat scores: ${items.map((t) => `${t.category} ${t.riskScore}`).join(', ')}`}>
      <div className="signal-columns">
        {items.map((t) => {
          const lit = Math.round((t.riskScore / 100) * SEGMENTS);
          return (
            <div key={t.id} className={`signal-col tone-${riskLevel(t.riskScore).tone}`}>
              <span className="signal-value">{t.riskScore}</span>
              <div className="signal-stack">
                {Array.from({ length: SEGMENTS }, (_, i) => (
                  <i key={i} className={SEGMENTS - i <= lit ? 'on' : ''} />
                ))}
              </div>
              <span className="signal-hatch" aria-hidden="true" />
              <span className="signal-label">{t.category}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
