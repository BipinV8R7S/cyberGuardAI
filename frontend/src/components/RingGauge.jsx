export function riskLevel(score) {
  if (score >= 90) return { label: 'CRITICAL', tone: 'red' };
  if (score >= 80) return { label: 'HIGH', tone: 'orange' };
  if (score >= 50) return { label: 'ELEVATED', tone: 'amber' };
  return { label: 'NOMINAL', tone: 'cyan' };
}

const TICKS = 72;

export default function RingGauge({ value, size = 220, stroke = 10, label, radar = false }) {
  const safe = Math.max(0, Math.min(100, Number(value) || 0));
  const c = size / 2;
  const r = radar ? size * 0.36 : (size - stroke) / 2 - 2;
  const circumference = 2 * Math.PI * r;
  const { tone } = riskLevel(safe);
  const dotR = r + stroke / 2 + 10;
  const outerR = size / 2 - 2;

  return (
    <div className={`ring-gauge tone-${tone}${radar ? ' radar' : ''}`} style={{ width: size, height: size }}>
      {radar && <div className="radar-sweep" aria-hidden="true" />}
      <svg viewBox={`0 0 ${size} ${size}`} width={size} height={size} role="img"
        aria-label={`${label ?? 'Score'}: ${value ?? 'unknown'} of 100`}>
        {radar && (
          <g className="radar-deco">
            <circle className="radar-outer" cx={c} cy={c} r={outerR} />
            <circle className="radar-dash" cx={c} cy={c} r={r * 0.62} />
            <circle className="radar-dash" cx={c} cy={c} r={r * 0.34} />
            <line className="radar-cross" x1={c - outerR} y1={c} x2={c - r * 0.7} y2={c} />
            <line className="radar-cross" x1={c + r * 0.7} y1={c} x2={c + outerR} y2={c} />
            <line className="radar-cross" x1={c} y1={c - outerR} x2={c} y2={c - r * 0.7} />
            <line className="radar-cross" x1={c} y1={c + r * 0.7} x2={c} y2={c + outerR} />
            <line className="radar-diag" x1={c - outerR * 0.95} y1={c + outerR * 0.32} x2={c + outerR * 0.95} y2={c - outerR * 0.32} />
            {Array.from({ length: TICKS }, (_, i) => {
              const a = (i / TICKS) * 2 * Math.PI - Math.PI / 2;
              const lit = i / TICKS < safe / 100;
              return (
                <circle key={i} className={`dot${lit ? ' lit' : ''}`}
                  cx={c + dotR * Math.cos(a)} cy={c + dotR * Math.sin(a)} r={i % 6 === 0 ? 2.4 : 1.6} />
              );
            })}
          </g>
        )}
        <circle className="ring-track" cx={c} cy={c} r={r} strokeWidth={stroke} />
        <circle className="ring-value" cx={c} cy={c} r={r} strokeWidth={stroke}
          strokeDasharray={`${(safe / 100) * circumference} ${circumference}`}
          transform={`rotate(-90 ${c} ${c})`} />
      </svg>
      <div className="ring-center">
        <span className="ring-number">{value ?? '--'}</span>
        {label && <span className="ring-label">{label}</span>}
      </div>
    </div>
  );
}
