import bcrypt from "bcrypt";

/**
 * Hashes a plaintext password using bcrypt.
 * Uses 10 salt rounds for secure and efficient hashing.
 */
export async function hashPassword(plain: string): Promise<string> {
  return bcrypt.hash(plain, 10);
}

/**
 * Compares a plaintext password against a hashed password.
 * Returns true if the password matches the hash, false otherwise.
 */
export async function verifyPassword(plain: string, hashed: string): Promise<boolean> {
  return bcrypt.compare(plain, hashed);
}
