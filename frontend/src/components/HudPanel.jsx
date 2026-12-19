export default function HudPanel({ code, title, accent = 'cyan', variant = 'line', className = '', children, aside }) {
  return (
    <div className={`hud-frame accent-${accent} frame-${variant} ${className}`}>
      <section className="hud-panel">
        <header className="hud-panel-head">
          <span className="callout-node" aria-hidden="true" />
          <span className="callout-line" aria-hidden="true" />
          {code && <span className="hud-code">{code}</span>}
          <h2>{title}</h2>
          <span className="hud-rule" aria-hidden="true" />
          {aside ?? <span className="hatch" aria-hidden="true" />}
        </header>
        <div className="hud-panel-body">{children}</div>
        <span className="frame-tab" aria-hidden="true" />
      </section>
    </div>
  );
}
