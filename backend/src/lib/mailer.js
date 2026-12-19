import nodemailer from 'nodemailer';

/**
 * Sends mail through SMTP when SMTP_HOST is set. Otherwise it logs the message to the
 * server console, so the password-reset flow still works in local development.
 */
export function createMailer(env = process.env) {
  if (!env.SMTP_HOST) {
    return {
      configured: false,
      async send({ to, subject, text }) {
        console.log(`[mail:dev] To: ${to} | Subject: ${subject}\n${text}`);
      }
    };
  }

  const transport = nodemailer.createTransport({
    host: env.SMTP_HOST,
    port: Number(env.SMTP_PORT || 587),
    secure: env.SMTP_SECURE === 'true',
    auth: env.SMTP_USER ? { user: env.SMTP_USER, pass: env.SMTP_PASS } : undefined
  });

  return {
    configured: true,
    async send({ to, subject, text }) {
      await transport.sendMail({ from: env.MAIL_FROM || env.SMTP_USER, to, subject, text });
    }
  };
}
