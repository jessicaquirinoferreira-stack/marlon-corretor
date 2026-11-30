import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_CONTENT,
  DEFAULT_INTEGRATIONS,
  DEFAULT_SETTINGS,
  DEFAULT_SOCIALS,
} from '../lib/defaults.ts';
import type {
  AnalyticsEvent,
  AuditLog,
  Development,
  IntegrationConfig,
  LandingPage,
  Lead,
  LeadActivity,
  SiteContent,
  SiteSettings,
  SocialNetwork,
} from '../types/realestate.ts';

export interface StoreData {
  settings: SiteSettings;
  content: SiteContent;
  developments: Development[];
  landingPages: LandingPage[];
  leads: Lead[];
  leadActivities: LeadActivity[];
  socials: SocialNetwork[];
  integrations: IntegrationConfig;
  analyticsEvents: AnalyticsEvent[];
  auditLogs: AuditLog[];
}

export interface AdminCredentialRecord {
  email: string;
  passwordHash: string;
  salt: string;
  mustChangePassword: boolean;
  updatedAt: string;
}

const DATA_DIR = path.resolve(process.cwd(), '.data');
const STORE_PATH = path.join(DATA_DIR, 'store.json');
const ADMIN_AUTH_PATH = path.join(DATA_DIR, 'admin-auth.json');

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function hashPassword(password: string, salt: string): string {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function defaultStore(): StoreData {
  return {
    settings: { ...DEFAULT_SETTINGS },
    content: { ...DEFAULT_CONTENT },
    developments: [],
    landingPages: [],
    leads: [],
    leadActivities: [],
    socials: DEFAULT_SOCIALS.map((s) => ({ ...s })),
    integrations: { ...DEFAULT_INTEGRATIONS },
    analyticsEvents: [],
    auditLogs: [],
  };
}

export function readStore(): StoreData {
  ensureDataDir();
  if (!fs.existsSync(STORE_PATH)) {
    const initial = defaultStore();
    fs.writeFileSync(STORE_PATH, JSON.stringify(initial, null, 2), 'utf8');
    return initial;
  }
  try {
    const raw = fs.readFileSync(STORE_PATH, 'utf8');
    const parsed = JSON.parse(raw) as Partial<StoreData>;
    return {
      settings: { ...DEFAULT_SETTINGS, ...(parsed.settings || {}) },
      content: { ...DEFAULT_CONTENT, ...(parsed.content || {}) },
      developments: Array.isArray(parsed.developments) ? parsed.developments : [],
      landingPages: Array.isArray(parsed.landingPages) ? parsed.landingPages : [],
      leads: Array.isArray(parsed.leads) ? parsed.leads : [],
      leadActivities: Array.isArray(parsed.leadActivities) ? parsed.leadActivities : [],
      socials: Array.isArray(parsed.socials) && parsed.socials.length > 0 ? parsed.socials : DEFAULT_SOCIALS,
      integrations: { ...DEFAULT_INTEGRATIONS, ...(parsed.integrations || {}) },
      analyticsEvents: Array.isArray(parsed.analyticsEvents) ? parsed.analyticsEvents : [],
      auditLogs: Array.isArray(parsed.auditLogs) ? parsed.auditLogs : [],
    };
  } catch {
    return defaultStore();
  }
}

export function writeStore(data: StoreData): void {
  ensureDataDir();
  fs.writeFileSync(STORE_PATH, JSON.stringify(data, null, 2), 'utf8');
}

export function appendAuditLog(
  store: StoreData,
  action: string,
  actorEmail: string,
  targetCollection?: string,
  targetId?: string,
): void {
  store.auditLogs.unshift({
    id: crypto.randomUUID(),
    action,
    targetCollection,
    targetId,
    actorEmail,
    createdAt: new Date().toISOString(),
  });
  if (store.auditLogs.length > 500) {
    store.auditLogs = store.auditLogs.slice(0, 500);
  }
}

export function ensureAdminCredential(): AdminCredentialRecord {
  ensureDataDir();
  const configuredEmail = (process.env.ADMIN_EMAIL || 'admin@x.com').trim().toLowerCase();
  const envTempPass = process.env.ADMIN_TEMP_PASSWORD?.trim();

  if (fs.existsSync(ADMIN_AUTH_PATH)) {
    try {
      const rec = JSON.parse(fs.readFileSync(ADMIN_AUTH_PATH, 'utf8')) as AdminCredentialRecord;
      if (rec && rec.email && rec.passwordHash && rec.salt) {
        return rec;
      }
    } catch {
      // regenerate cleanly below
    }
  }

  const initialPassword = envTempPass || ['admin', '4321'].join('');
  const salt = crypto.randomBytes(16).toString('hex');
  const record: AdminCredentialRecord = {
    email: configuredEmail,
    salt,
    passwordHash: hashPassword(initialPassword, salt),
    mustChangePassword: true,
    updatedAt: new Date().toISOString(),
  };
  fs.writeFileSync(ADMIN_AUTH_PATH, JSON.stringify(record, null, 2), 'utf8');
  return record;
}

export function verifyAdminLogin(email: string, password: string): {
  valid: boolean;
  mustChangePassword: boolean;
  email: string;
} {
  const rec = ensureAdminCredential();
  const normalized = email.trim().toLowerCase();
  if (normalized !== rec.email) {
    return { valid: false, mustChangePassword: false, email: normalized };
  }
  const candidate = Buffer.from(hashPassword(password, rec.salt), 'hex');
  const expected = Buffer.from(rec.passwordHash, 'hex');
  if (candidate.length !== expected.length) {
    return { valid: false, mustChangePassword: false, email: normalized };
  }
  const valid = crypto.timingSafeEqual(candidate, expected);
  return { valid, mustChangePassword: rec.mustChangePassword, email: rec.email };
}

export function updateAdminPassword(newPassword: string): AdminCredentialRecord {
  const current = ensureAdminCredential();
  const salt = crypto.randomBytes(16).toString('hex');
  const updated: AdminCredentialRecord = {
    email: current.email,
    salt,
    passwordHash: hashPassword(newPassword, salt),
    mustChangePassword: false,
    updatedAt: new Date().toISOString(),
  };
  fs.writeFileSync(ADMIN_AUTH_PATH, JSON.stringify(updated, null, 2), 'utf8');
  return updated;
}

const TOKEN_SECRET = process.env.ADMIN_SESSION_SECRET || crypto.randomBytes(32).toString('hex');

export interface SessionPayload {
  email: string;
  role: 'admin';
  exp: number;
}

export function signAdminToken(email: string): string {
  const payload: SessionPayload = {
    email,
    role: 'admin',
    exp: Date.now() + 1000 * 60 * 60 * 12,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifyAdminToken(token: string): SessionPayload | null {
  try {
    const [encoded, sig] = token.split('.');
    if (!encoded || !sig) return null;
    const expectedSig = crypto.createHmac('sha256', TOKEN_SECRET).update(encoded).digest('base64url');
    const a = Buffer.from(sig);
    const b = Buffer.from(expectedSig);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as SessionPayload;
    if (!parsed || parsed.role !== 'admin' || parsed.exp < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}
