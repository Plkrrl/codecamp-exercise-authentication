import crypto from "crypto";

export interface Session {
  userId: string;
  role: "admin" | "editor" | "viewer";
  createdAt: Date;
}

// In-memory store for active sessions, mapping session tokens to Session objects
const sessions = new Map<string, Session>();

/**
 * Creates a new session for a user, generates a random UUID token,
 * stores it in the in-memory map, and returns the token.
 */
export function createSession(userId: string, role: Session["role"]): string {
  const token = crypto.randomUUID();
  sessions.set(token, {
    userId,
    role,
    createdAt: new Date(),
  });
  return token;
}

/**
 * Retrieves the session object associated with the provided token,
 * or returns null if no such session exists.
 */
export function getSession(token: string): Session | null {
  return sessions.get(token) || null;
}

/**
 * Deletes the session associated with the provided token.
 * Returns true if the session existed and was deleted, false otherwise.
 */
export function deleteSession(token: string): boolean {
  return sessions.delete(token);
}

/**
 * Clears all active sessions from the memory store.
 * Primarily used for resetting test states.
 */
export function clearSessions(): void {
  sessions.clear();
}
