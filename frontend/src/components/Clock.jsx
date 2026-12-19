import { useEffect, useState } from 'react';

const pad = (n) => String(n).padStart(2, '0');

export default function Clock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const id = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(id);
  }, []);
  return (
    <div className="hud-clock" aria-label="Local time">
      <span className="hud-clock-label">SYS.TIME</span>
      <time dateTime={now.toISOString()}>
        {pad(now.getHours())}:{pad(now.getMinutes())}:{pad(now.getSeconds())}
      </time>
      <span className="hud-clock-date">
        {now.getFullYear()}.{pad(now.getMonth() + 1)}.{pad(now.getDate())}
      </span>
    </div>
  );
}
