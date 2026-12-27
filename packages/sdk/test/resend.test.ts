import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { ResendEmailSender } from '../src/email/resend.js';
import type { AlertEmail } from '../src/email/interface.js';

const sampleAlert: AlertEmail = {
  clientEventId: '11111111-1111-4111-8111-111111111111',
  eventType: 'decoy_route',
  blockScope: 'ip',
  routePattern: '/api/internal/export-users',
  httpMethod: 'GET',
  fieldNames: ['x-api-key'],
  fieldTypes: { 'x-api-key': 'string' },
  ipHash: 'abcdef1234567890',
  occurredAt: '2026-12-27T07:00:00.000Z',
};

describe('ResendEmailSender', () => {
  it('validates required constructor options', () => {
    assert.throws(
      () => new ResendEmailSender({ apiKey: '', from: 'a@b.example', to: 'c@d.example' }),
      /RESEND_API_KEY/
    );
    assert.throws(
      () => new ResendEmailSender({ apiKey: 're_test', from: '', to: 'c@d.example' }),
      /ALERT_EMAIL_FROM/
    );
    assert.throws(
      () => new ResendEmailSender({ apiKey: 're_test', from: 'a@b.example', to: '' }),
      /ALERT_EMAIL_TO/
    );
  });

  it('sends a properly formatted privacy-safe payload to Resend', async () => {
    let capturedUrl = '';
    let capturedAuth = '';
    let capturedBody: Record<string, unknown> = {};

    const fakeFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      const headers = new Headers(init?.headers);
      capturedAuth = headers.get('authorization') ?? '';
      capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      return new Response(JSON.stringify({ id: 'email_123' }), { status: 200 });
    };

    const sender = new ResendEmailSender({
      apiKey: 're_fake_test_key',
      from: 'Decoy Shield <alerts@demo.example>',
      to: 'founder@demo.example',
      fetchImpl: fakeFetch,
    });

    await sender.send(sampleAlert);

    assert.equal(capturedUrl, 'https://api.resend.com/emails');
    assert.equal(capturedAuth, 'Bearer re_fake_test_key');
    assert.equal(capturedBody.from, 'Decoy Shield <alerts@demo.example>');
    assert.deepEqual(capturedBody.to, ['founder@demo.example']);
    assert.match(String(capturedBody.subject), /decoy_route/);
    assert.match(String(capturedBody.text), /\/api\/internal\/export-users/);
    assert.match(String(capturedBody.html), /abcdef1234567890/);
    assert.equal(JSON.stringify(capturedBody).includes('re_fake_test_key'), false);
  });

  it('throws cleanly when Resend returns a non-2xx error', async () => {
    const failingFetch: typeof fetch = async () => new Response('rate limited', { status: 429 });
    const sender = new ResendEmailSender({
      apiKey: 're_fake_test_key',
      from: 'alerts@demo.example',
      to: 'founder@demo.example',
      fetchImpl: failingFetch,
    });

    await assert.rejects(() => sender.send(sampleAlert), /HTTP 429/);
  });

  it('escapes HTML characters in alert fields', async () => {
    let capturedHtml = '';
    const fakeFetch: typeof fetch = async (_input, init) => {
      const body = JSON.parse(String(init?.body ?? '{}')) as { html: string };
      capturedHtml = body.html;
      return new Response('{}', { status: 200 });
    };

    const sender = new ResendEmailSender({
      apiKey: 're_fake_test_key',
      from: 'alerts@demo.example',
      to: 'founder@demo.example',
      fetchImpl: fakeFetch,
    });

    await sender.send({
      ...sampleAlert,
      routePattern: '/api/<script>alert(1)</script>',
    });

    assert.equal(capturedHtml.includes('<script>'), false);
    assert.equal(capturedHtml.includes('&lt;script&gt;'), true);
  });
});
