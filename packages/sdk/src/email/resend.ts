import type { AlertEmail, EmailSender } from './interface.js';

export interface ResendEmailSenderOptions {
  /** Resend API key from your `.env` file (`RESEND_API_KEY`, never hardcode). */
  apiKey: string;
  /** Verified sender address, e.g. `'Decoy Shield <alerts@yourdomain.com>'`. */
  from: string;
  /** Developer email address receiving security alerts. */
  to: string | string[];
  /** Optional custom fetch function (used in unit tests). */
  fetchImpl?: typeof fetch;
  /** Optional override for the API endpoint (defaults to Resend's official endpoint). */
  endpointUrl?: string;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Real email sender powered by Resend's REST API (`POST https://api.resend.com/emails`).
 * Sends ONLY privacy-safe alert metadata — never passwords, tokens, raw IPs, or customer records.
 */
export class ResendEmailSender implements EmailSender {
  private readonly apiKey: string;
  private readonly from: string;
  private readonly to: string[];
  private readonly fetchImpl: typeof fetch;
  private readonly endpointUrl: string;

  constructor(options: ResendEmailSenderOptions) {
    const apiKey = options.apiKey?.trim();
    const from = options.from?.trim();
    const toList = Array.isArray(options.to) ? options.to : [options.to];
    const cleanTo = toList.map((addr) => addr.trim()).filter(Boolean);

    if (!apiKey) {
      throw new Error('ResendEmailSender requires RESEND_API_KEY.');
    }
    if (!from) {
      throw new Error('ResendEmailSender requires ALERT_EMAIL_FROM.');
    }
    if (cleanTo.length === 0) {
      throw new Error('ResendEmailSender requires at least one recipient in ALERT_EMAIL_TO.');
    }

    this.apiKey = apiKey;
    this.from = from;
    this.to = cleanTo;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.endpointUrl = options.endpointUrl ?? 'https://api.resend.com/emails';
  }

  async send(alert: AlertEmail): Promise<void> {
    const fields = alert.fieldNames.length > 0 ? alert.fieldNames.join(', ') : '(none)';
    const subject = `[Decoy Shield] ${alert.eventType} (${alert.blockScope})`;

    const text = [
      'Decoy Shield recorded a decoy trigger.',
      '',
      `Event type:    ${alert.eventType}`,
      `Block scope:   ${alert.blockScope}`,
      `Route pattern: ${alert.httpMethod} ${alert.routePattern}`,
      `Fields:        ${fields}`,
      `IP hash:       ${alert.ipHash ?? 'unknown'}`,
      `Occurred at:   ${alert.occurredAt}`,
      `Event ID:      ${alert.clientEventId}`,
      '',
      'No passwords, tokens, raw IPs, or customer records are included in this alert.',
    ].join('\n');

    const html = [
      '<h2>Decoy Shield Alert</h2>',
      '<ul>',
      `<li><strong>Event type:</strong> ${escapeHtml(alert.eventType)}</li>`,
      `<li><strong>Block scope:</strong> ${escapeHtml(alert.blockScope)}</li>`,
      `<li><strong>Route pattern:</strong> ${escapeHtml(alert.httpMethod)} ${escapeHtml(alert.routePattern)}</li>`,
      `<li><strong>Fields:</strong> ${escapeHtml(fields)}</li>`,
      `<li><strong>IP hash:</strong> ${escapeHtml(alert.ipHash ?? 'unknown')}</li>`,
      `<li><strong>Occurred at:</strong> ${escapeHtml(alert.occurredAt)}</li>`,
      `<li><strong>Event ID:</strong> ${escapeHtml(alert.clientEventId)}</li>`,
      '</ul>',
      '<p>No passwords, tokens, raw IPs, or customer records are included in this alert.</p>',
    ].join('\n');

    const res = await this.fetchImpl(this.endpointUrl, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: this.from,
        to: this.to,
        subject,
        text,
        html,
      }),
    });

    if (!res.ok) {
      throw new Error(`Resend API error: HTTP ${res.status}`);
    }
  }
}
