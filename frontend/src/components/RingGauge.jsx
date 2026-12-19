export function riskLevel(score) {
  if (score >= 90) return { label: 'CRITICAL', tone: 'red' };
  if (score >= 80) return { label: 'HIGH', tone: 'orange' };
  if (score >= 50) return { label: 'ELEVATED', tone: 'amber' };
  return { label: 'NOMINAL', tone: 'cyan' };
}

const TICKS = 60;

export default function RingGauge({ value, size = 220, stroke = 10, label, showTicks = true }) {
  const safe = Math.max(0, Math.min(100, Number(value) || 0));
  const r = (size - stroke) / 2 - (showTicks ? 14 : 2);
  const c = size / 2;
  const circumference = 2 * Math.PI * r;
  const { tone } = riskLevel(safe);
  const tickR1 = r + stroke / 2 + 5;
  const tickR2 = tickR1 + 7;

  return (
    <div className={`ring-gauge tone-${tone}`} style={{ width: size, height: size }}>
      <svg viewBox={`0 0 ${size} ${size}`} width={size} height={size} role="img"
        aria-label={`${label ?? 'Score'}: ${value ?? 'unknown'} of 100`}>
        {showTicks && Array.from({ length: TICKS }, (_, i) => {
          const a = (i / TICKS) * 2 * Math.PI - Math.PI / 2;
          const lit = i / TICKS < safe / 100;
          const major = i % 5 === 0;
          return (
            <line key={i} className={`tick${lit ? ' lit' : ''}`}
              x1={c + tickR1 * Math.cos(a)} y1={c + tickR1 * Math.sin(a)}
              x2={c + (major ? tickR2 + 3 : tickR2) * Math.cos(a)} y2={c + (major ? tickR2 + 3 : tickR2) * Math.sin(a)} />
          );
        })}
        <circle className="ring-track" cx={c} cy={c} r={r} strokeWidth={stroke} />
        <circle className="ring-value" cx={c} cy={c} r={r} strokeWidth={stroke}
          strokeDasharray={`${(safe / 100) * circumference} ${circumference}`}
          transform={`rotate(-90 ${c} ${c})`} />
        <circle className="ring-inner" cx={c} cy={c} r={r - stroke - 6} />
      </svg>
      <div className="ring-center">
        <span className="ring-number">{value ?? '--'}</span>
        {label && <span className="ring-label">{label}</span>}
      </div>
    </div>
  );
}
