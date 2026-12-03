export class MailError extends Error {
  status?: number;
  cause?: unknown;
}

export interface Message {
  to: string | string[];
  subject: string;
  html?: string;
  text?: string;
  replyTo?: string;
  /** Same key = same mail; auto-generated when omitted. */
  idempotencyKey?: string;
}

export interface Template {
  subject: string;
  html?: string;
  text?: string;
}

export interface MailerOptions {
  apiKey?: string;
  /** "a@b.co" or "Name <a@b.co>" */
  from: string;
  baseUrl?: string;
  retries?: number;
  retryDelayMs?: number;
  maxDelayMs?: number;
  timeoutMs?: number;
  maxRecipients?: number;
  maxOutbox?: number;
  maxBodyBytes?: number;
  dryRun?: boolean;
  templates?: Record<string, Template>;
  logger?: (event: string, data: { attempt: number; status?: number }) => void;
  fetch?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
}

export interface SendResult {
  id: string;
  dryRun?: boolean;
}

export interface Mailer {
  send(message: Message): Promise<SendResult>;
  sendTemplate(
    name: string,
    args: { to: string | string[]; vars?: Record<string, unknown>; replyTo?: string; idempotencyKey?: string }
  ): Promise<SendResult>;
  /** Messages captured in dry-run mode. */
  outbox: Array<Record<string, unknown>>;
}

export function createMailer(options: MailerOptions): Mailer;
export function escapeHtml(value: unknown): string;
export function renderTemplate(template: string, vars?: Record<string, unknown>, options?: { escape?: boolean }): string;
export function htmlTemplate(strings: TemplateStringsArray, ...values: unknown[]): string;
