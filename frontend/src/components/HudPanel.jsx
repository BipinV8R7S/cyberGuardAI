export default function HudPanel({ code, title, accent = 'cyan', className = '', children, aside }) {
  return (
    <section className={`hud-panel accent-${accent} ${className}`}>
      <span className="corner tl" aria-hidden="true" />
      <span className="corner tr" aria-hidden="true" />
      <span className="corner bl" aria-hidden="true" />
      <span className="corner br" aria-hidden="true" />
      <header className="hud-panel-head">
        {code && <span className="hud-code">{code}</span>}
        <h2>{title}</h2>
        <span className="hud-rule" aria-hidden="true" />
        {aside}
      </header>
      <div className="hud-panel-body">{children}</div>
    </section>
  );
}
