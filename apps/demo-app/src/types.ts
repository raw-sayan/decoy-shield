export type UserRole = 'member' | 'admin';

export interface UserRecord {
  id: string;
  email: string;
  fullName: string;
  role: UserRole;
  passwordHash: string;
  createdAt: string;
}

/**
 * Safe representation sent over HTTP.
 * Never includes `passwordHash` or any decoy marker.
 */
export interface PublicUser {
  id: string;
  email: string;
  fullName: string;
  role: UserRole;
  createdAt: string;
}

export interface SessionRecord {
  id: string;
  userId: string;
  tokenHash: string;
  revokedAt: string | null;
  expiresAt: string;
  createdAt: string;
}

export type AuthSource = 'bearer' | 'cookie';

export interface AuthContext {
  userId: string;
  sessionId: string;
  authSource: AuthSource;
}

export function toPublicUser(user: UserRecord): PublicUser {
  return {
    id: user.id,
    email: user.email,
    fullName: user.fullName,
    role: user.role,
    createdAt: user.createdAt,
  };
}
