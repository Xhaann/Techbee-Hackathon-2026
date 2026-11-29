// Starts an isolated API server for the browser tests: temporary accounts, incident and conversation stores, the AI provider
// disabled and every AI_/OPENAI_/FOUNDRY_ variable removed. It runs from a temporary directory, so no .env file is read, and
// it deletes everything it created when it stops. Nothing touches backend/var.
//
//   E2E_PYTHON    Python with the backend requirements (default: ../backend/.venv/bin/python)
//   E2E_API_PORT  port to listen on (default 8100)
//   E2E_WEB_ORIGIN  the frontend origin allowed by CORS (default http://127.0.0.1:3100)
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ACCOUNTS } from "./accounts.mjs";

const backend = resolve(dirname(fileURLToPath(import.meta.url)), "../../../backend");
const python = process.env.E2E_PYTHON ?? join(backend, ".venv", process.platform === "win32" ? "Scripts/python.exe" : "bin/python");
const port = process.env.E2E_API_PORT ?? "8100";
const origin = process.env.E2E_WEB_ORIGIN ?? "http://127.0.0.1:3100";

const root = mkdtempSync(join(tmpdir(), "nida-e2e-"));
const work = join(root, "cwd");
mkdirSync(work);
const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^(AI_|OPENAI_|FOUNDRY_)/.test(key)));
Object.assign(env, {
  PYTHONPATH: backend,
  AI_PROVIDER: "disabled",
  AUTH_USERS_FILE: join(root, "auth", "users.json"),
  AUTH_TOKENS_FILE: join(root, "auth", "tokens.json"),
  INCIDENT_STORE_DIR: join(root, "incidents"),
  CONVERSATION_STORE_DIR: join(root, "conversations"),
  DEMO_INCIDENTS: "true",
  CORS_ORIGINS: `${origin},${origin.replace("127.0.0.1", "localhost")}`,
  RATE_LIMIT_REQUESTS: "10000",
  LOGIN_MAX_FAILURES: "50",
});

for (const { username, password, role } of ACCOUNTS) {
  const created = spawnSync(python, ["-m", "app.security.users", "--file", env.AUTH_USERS_FILE, "add", "--username", username,
    "--role", role, "--password-stdin"], { cwd: work, env, input: `${password}\n`, encoding: "utf8" });
  if (created.status !== 0) {
    console.error(`could not create ${username}: ${created.stderr || created.error}`);
    process.exit(1);
  }
}

const server = spawn(python, ["-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", port, "--log-level", "warning"],
  { cwd: work, env, stdio: "inherit" });
// The server writes its stores while shutting down, so the temporary directory is removed only after it has exited.
server.on("exit", (code) => {
  rmSync(root, { recursive: true, force: true });
  process.exit(code ?? 0);
});
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => {
    server.kill("SIGTERM");
    setTimeout(() => server.kill("SIGKILL"), 10_000).unref();
  });
}
