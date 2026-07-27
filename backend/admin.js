// admin.js - Single-admin account storage. No DB yet (see the Postgres
// migration notes), so this is a small JSON file, same convention as
// data/cwe-attack-map.json etc. Unlike those, admin.json is runtime user
// data (username, password hash, notification email) and is gitignored.

import fs from "fs";
import bcrypt from "bcryptjs";

const ADMIN_PATH = new URL("./data/admin.json", import.meta.url);

export const DEFAULT_DIGEST_INTERVAL_MINUTES = 15;

export function adminExists() {
  return fs.existsSync(ADMIN_PATH);
}

export function readAdmin() {
  if (!adminExists()) return null;
  const admin = JSON.parse(fs.readFileSync(ADMIN_PATH, "utf8"));
  // Backward compat: admin.json files created before digest interval was
  // configurable won't have this field.
  if (admin.digestIntervalMinutes == null) {
    admin.digestIntervalMinutes = DEFAULT_DIGEST_INTERVAL_MINUTES;
  }
  return admin;
}

export function createAdmin({ username, password, email }) {
  const passwordHash = bcrypt.hashSync(password, 12);
  const admin = {
    username,
    passwordHash,
    email,
    digestIntervalMinutes: DEFAULT_DIGEST_INTERVAL_MINUTES,
    createdAt: new Date().toISOString(),
  };
  fs.mkdirSync(new URL("./data", import.meta.url), { recursive: true });
  fs.writeFileSync(ADMIN_PATH, JSON.stringify(admin, null, 2));
  return admin;
}

export function verifyPassword(password, admin) {
  return bcrypt.compareSync(password, admin.passwordHash);
}

export function updateAdminSettings({ email, digestIntervalMinutes }) {
  const admin = readAdmin();
  if (!admin) throw new Error("No admin account exists");
  if (email !== undefined) admin.email = email;
  if (digestIntervalMinutes !== undefined) {
    admin.digestIntervalMinutes = digestIntervalMinutes;
  }
  fs.writeFileSync(ADMIN_PATH, JSON.stringify(admin, null, 2));
  return admin;
}
