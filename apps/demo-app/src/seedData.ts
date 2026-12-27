import crypto from 'node:crypto';
import { hashPassword } from './crypto.js';
import type { UserRole } from './types.js';

export interface SeedUserInput {
  id: number;
  email: string;
  fullName: string;
  role: UserRole;
  password: string;
  createdAt: string;
}

const FIRST_NAMES = [
  'Aarav', 'Maya', 'Noah', 'Priya', 'Liam', 'Sana', 'Ethan', 'Nadia', 'Lucas', 'Riya',
  'Owen', 'Tara', 'Caleb', 'Ananya', 'Miles', 'Elena', 'Jack', 'Zara', 'Leo', 'Kiran',
] as const;

const LAST_NAMES = [
  'Patel', 'Chen', 'Rivera', 'Brooks', 'Singh', 'Miller', 'Diaz', 'Kapoor', 'Hayes', 'Kim',
] as const;

/**
 * Shared demo password for synthetic test users only.
 * Not a real credential; all accounts use the reserved `.example` domain.
 */
export const DEMO_USER_PASSWORD = 'demo-only-password-2026';

/**
 * Builds 100 completely synthetic fake users (zero real personal data).
 * - Uses RFC 2606 `.example` domain so no real email can ever be delivered.
 * - Leaves 3 random unused slots inside `1..103` (never trailing 101..103) and spreads
 *   `created_at` over the last 90 days so decoy users blend naturally in ID and time.
 */
export function generateFakeUsers(count = 100, reserveSlots = 3): SeedUserInput[] {
  const totalSpan = count + reserveSlots;
  const reserved = new Set<number>();
  while (reserved.size < reserveSlots) {
    // Keep gaps strictly inside the range so decoys never sit at the very start or end.
    const slot = crypto.randomInt(3, totalSpan - 1);
    reserved.add(slot);
  }

  const now = Date.now();
  const ninetyDaysMs = 90 * 24 * 60 * 60 * 1000;
  const users: SeedUserInput[] = [];
  let createdCount = 0;

  for (let id = 1; id <= totalSpan; id++) {
    if (reserved.has(id)) {
      continue;
    }
    createdCount += 1;
    const first = FIRST_NAMES[(createdCount - 1) % FIRST_NAMES.length] ?? 'User';
    const last = LAST_NAMES[Math.floor((createdCount - 1) / FIRST_NAMES.length) % LAST_NAMES.length] ?? 'Demo';
    const padded = String(id).padStart(3, '0');
    const createdAt = new Date(now - crypto.randomInt(1, ninetyDaysMs)).toISOString();
    users.push({
      id,
      email: `user${padded}@demo.example`,
      fullName: `${first} ${last}`,
      role: createdCount <= 2 ? 'admin' : 'member',
      password: DEMO_USER_PASSWORD,
      createdAt,
    });
  }
  return users;
}

/**
 * Pre-hashed version for fast seeding (each user still gets a unique random salt).
 */
export function buildSeedRows(count = 100, reserveSlots = 3): Array<{
  id: number;
  email: string;
  fullName: string;
  role: UserRole;
  passwordHash: string;
  createdAt: string;
}> {
  return generateFakeUsers(count, reserveSlots).map((u) => ({
    id: u.id,
    email: u.email,
    fullName: u.fullName,
    role: u.role,
    passwordHash: hashPassword(u.password),
    createdAt: u.createdAt,
  }));
}
