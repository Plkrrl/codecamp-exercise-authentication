import type { Session } from "./session.js";

export type Permission =
  | "user:read"
  | "user:write"
  | "user:delete"
  | "post:read"
  | "post:write"
  | "post:delete";

// Defines mapping of roles to their permitted actions for RBAC authorization
const ROLE_PERMISSIONS: Record<Session["role"], Permission[]> = {
  admin: ["user:read", "user:write", "user:delete", "post:read", "post:write", "post:delete"],
  editor: ["user:read", "post:read", "post:write"],
  viewer: ["user:read", "post:read"],
};

/**
 * Asserts whether the session role is authorized for the given permission.
 * Throws a forbidden error if unauthorized.
 */
export function assertCan(session: Session, permission: Permission): void {
  const permissions = ROLE_PERMISSIONS[session.role];
  if (!permissions || !permissions.includes(permission)) {
    throw new Error(`Forbidden: missing permission ${permission}`);
  }
}
