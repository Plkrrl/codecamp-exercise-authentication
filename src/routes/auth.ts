import { getUserByEmail, getUserById, deleteUser as removeUser } from "../store.js";
import { verifyPassword } from "../lib/password.js";
import { createSession, getSession, deleteSession } from "../lib/session.js";
import { assertCan } from "../lib/auth.js";

/**
 * Authenticates a user by email and password, creates a new session,
 * and returns the session token along with the user profile (excluding password hash).
 */
export async function login(input: { email: string; password: string }) {
  const user = getUserByEmail(input.email);
  if (!user) {
    throw new Error("Invalid email or password");
  }
  const isPasswordValid = await verifyPassword(input.password, user.passwordHash);
  if (!isPasswordValid) {
    throw new Error("Invalid email or password");
  }
  const token = createSession(user.id, user.role);
  const { passwordHash, ...userWithoutPasswordHash } = user;
  return { token, user: userWithoutPasswordHash };
}

/**
 * Logs out a user by deleting their session from the session store.
 */
export function logout(input: { token: string }) {
  const success = deleteSession(input.token);
  return { success };
}

/**
 * Retrieves the profile of the currently logged-in user if the session token is valid.
 * Returns the user profile excluding the password hash.
 */
export function getProfile(input: { token: string }) {
  const session = getSession(input.token);
  if (!session) {
    throw new Error("Forbidden: invalid session token");
  }
  const user = getUserById(session.userId);
  if (!user) {
    throw new Error("User not found");
  }
  const { passwordHash, ...userWithoutPasswordHash } = user;
  return userWithoutPasswordHash;
}

/**
 * Deletes a user by ID. Requires a valid session token and "user:delete" permission.
 */
export function deleteUser(input: { token: string; userId: string }) {
  const session = getSession(input.token);
  if (!session) {
    throw new Error("Forbidden: invalid session token");
  }
  assertCan(session, "user:delete");
  removeUser(input.userId);
}
